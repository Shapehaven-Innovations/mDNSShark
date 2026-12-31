import Foundation
import Network

/// Remembers which addresses and ports this app's scanner asked, so the Packets tab can hide what a capture holds of it.
/// Kept in memory only: probes from before this launch are unknown.
final class ScanTrafficLedger: @unchecked Sendable {
    static let shared = ScanTrafficLedger()
    /// About ten scans of a network with 50 devices.
    static let maxProbes = 16_384

    struct Probe: Equatable, Sendable {
        let ip: String
        let port: Int
        let at: Date
        /// The connection's own port, once the sender knows it.
        var localPort: Int?
    }

    private let lock = NSLock()
    private var stored: [Probe] = []
    /// How many probes were trimmed, so that an id still finds its probe.
    private var trimmed = 0
    private var cached: ScanTrafficFilter?

    /// Returns an id for `setLocalPort`.
    @discardableResult
    func record(ip: String, port: Int, at date: Date = Date()) -> Int {
        lock.withLock {
            let id = trimmed + stored.count
            stored.append(Probe(ip: ip, port: port, at: date))
            // Trimmed in large steps, because dropping one probe from the front moves all others.
            if stored.count >= 2 * Self.maxProbes {
                trimmed += stored.count - Self.maxProbes
                stored.removeFirst(stored.count - Self.maxProbes)
            }
            cached = nil
            return id
        }
    }

    /// A probe that goes around the capture is not recorded, because it could only hide another app's packets.
    @discardableResult
    func record(ip: String, port: Int, isDirect: Bool) -> Int? {
        isDirect ? nil : record(ip: ip, port: port)
    }

    /// Narrows a probe to one connection, so another app's packets to the same address and port stay visible.
    func setLocalPort(_ localPort: Int?, of id: Int?) {
        guard let localPort, localPort > 0, let id else { return }
        lock.withLock {
            guard stored.indices.contains(id - trimmed), stored[id - trimmed].localPort != localPort else { return }
            stored[id - trimmed].localPort = localPort
            cached = nil
        }
    }

    /// For probes sent through URLSession.
    @discardableResult
    func record(_ url: URL) -> Int? {
        guard let host = url.host else { return nil }
        return record(ip: host, port: url.port ?? (url.scheme?.lowercased() == "https" ? 443 : 80))
    }

    /// The newest `maxProbes`, oldest first.
    func probes() -> [Probe] { lock.withLock { Array(stored.suffix(Self.maxProbes)) } }

    var hasProbes: Bool { lock.withLock { !stored.isEmpty } }

    /// Built again only after another probe or a newly known local port, because the packet list asks for it on every update.
    func filter() -> ScanTrafficFilter {
        lock.withLock {
            if let cached { return cached }
            let filter = ScanTrafficFilter(probes: Array(stored.suffix(Self.maxProbes)))
            cached = filter
            return filter
        }
    }
}

extension NWConnection {
    /// The port this side uses; nil until the connection has a path.
    var localPort: Int? {
        guard case .hostPort(_, let port)? = currentPath?.localEndpoint else { return nil }
        return Int(port.rawValue)
    }
}

/// Tells the scanner's own packets by address, port, time and, when the sender knew it, the connection's own port.
struct ScanTrafficFilter: Sendable {
    /// Longer than any probe's timeout.
    static let secondsAfterProbe: TimeInterval = 10

    private struct Target: Hashable {
        let ip: String
        let port: Int
    }

    private let probes: [Target: [ScanTrafficLedger.Probe]]
    private let covered: ClosedRange<Date>?
    private let before: TimeInterval, after: TimeInterval

    init(probes: [ScanTrafficLedger.Probe], before: TimeInterval = 1, after: TimeInterval = ScanTrafficFilter.secondsAfterProbe) {
        // Packets carry IPv6 addresses without the interface suffix a scan target can have.
        self.probes = Dictionary(grouping: probes) { Target(ip: String($0.ip.prefix { $0 != "%" }), port: $0.port) }
        let dates = probes.map(\.at)
        covered = dates.min().flatMap { first in dates.max().map { first.addingTimeInterval(-before)...$0.addingTimeInterval(after) } }
        self.before = before
        self.after = after
    }

    /// Discovery (mDNS, SSDP) is shared with the system, so DNS, mDNS and multicast packets are never hidden.
    func hides(_ packet: PacketModel) -> Bool {
        guard !packet.isDecryptedRequest,
              packet.protocolName != "DNS", packet.protocolName != "mDNS" else { return false }
        let isOutbound = packet.direction == .outbound
        guard let port = isOutbound ? packet.destinationPort : packet.sourcePort else { return false }
        return hides(ip: isOutbound ? packet.destinationIP : packet.sourceIP, port: port,
                     localPort: isOutbound ? packet.sourcePort : packet.destinationPort, at: packet.timestamp)
    }

    func hides(ip: String, port: Int, localPort: Int?, at date: Date) -> Bool {
        guard covered?.contains(date) == true, let probed = probes[Target(ip: ip, port: port)] else { return false }
        return probed.contains {
            let age = date.timeIntervalSince($0.at)
            return age >= -before && age <= after && ($0.localPort == nil || $0.localPort == localPort)
        }
    }
}

/// The line above the packets.
enum PacketListHeader {
    static func text(shown: Int, decrypted: Int = 0, total: Int, hiddenScan: Int, isSearching: Bool) -> String {
        let packets = shown - decrypted
        let requests = decrypted == 0 ? "" : " · \(decrypted.formatted()) decrypted \(decrypted == 1 ? "request" : "requests")"
        let count = isSearching ? "\(shown.formatted()) of \(total.formatted()) entries match"
            : "\(packets.formatted()) \(packets == 1 ? "packet" : "packets")\(requests)"
        return hiddenScan == 0 ? count : count + " · \(hiddenScan.formatted()) hidden (my scan)"
    }
}
