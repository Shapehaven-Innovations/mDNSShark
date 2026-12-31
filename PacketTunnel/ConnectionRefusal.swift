// PacketTunnel/ConnectionRefusal.swift
import Network

/// A TCP connection answered with a reset, defined once for the app's subnet sweep and the capture relay.
enum ConnectionRefusal {
    /// True only for a real refusal; a wait caused by the Local Network permission never counts.
    static func isRefusal(_ error: NWError, unsatisfiedReason: NWPath.UnsatisfiedReason?) -> Bool {
        guard unsatisfiedReason != .localNetworkDenied, case .posix(let code) = error else { return false }
        return code == .ECONNREFUSED
    }

    /// A connection the other side dropped. It proves a host, but says nothing about the port.
    static func isReset(_ error: NWError, unsatisfiedReason: NWPath.UnsatisfiedReason?) -> Bool {
        guard unsatisfiedReason != .localNetworkDenied, case .posix(let code) = error else { return false }
        return code == .ECONNRESET
    }

    /// Whether the relay may reset a SYN whose upstream connection failed. On the captured LAN only a real refusal does,
    /// so the app's sweep never reads a dead address as one that refused.
    static func relaySendsReset(to destinationIP: String, lanRoute: LANIPv4Route?, error: NWError?,
                                unsatisfiedReason: NWPath.UnsatisfiedReason?) -> Bool {
        guard lanRoute?.contains(destinationIP) == true else { return true }
        return error.map { isRefusal($0, unsatisfiedReason: unsatisfiedReason) } == true
    }
}
