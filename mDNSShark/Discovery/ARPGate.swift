// mDNSShark/Discovery/ARPGate.swift
import Foundation
import DeviceFingerprint

/// Waits for a host's MAC to appear in the ARP table before anything active is sent to it, so the probes know the MAC (camera ports, MAC facts).
/// Platform-neutral: the table read, the trigger and the timing are passed in.
enum ARPGate {
    /// How long to wait for an ARP entry that is missing at first look. Worst case per host is `maxWait` plus the trigger's own timeout.
    struct Timing {
        var pollInterval: Duration
        var maxWait: Duration
        /// Design decision 12: poll every 250 ms for up to 1.5 s, since the subnet sweep's SYN to port 80 creates the entry by then.
        static let standard = Timing(pollInterval: .milliseconds(250), maxWait: .milliseconds(1500))
    }

    /// Device test T9: one NBSTAT datagram for a host still missing from the ARP table after the wait, so the kernel resolves it.
    /// Set to false if T9 shows entries always exist within `Timing.standard.maxWait`.
    static let sendsNBSTATTriggerAfterWait = true

    /// Polls a missing entry until it resolves, the table turns out to hide MACs, or the wait runs out; then sends the trigger once,
    /// if given, and reads once more. `lookup` runs off the main actor because it is a blocking sysctl.
    static func waitForMAC(ip: String, lookup: @escaping @Sendable (String) -> ARPLookup, trigger: ((String) async -> Void)?,
                           timing: Timing) async -> String? {
        var waited: Duration = .zero
        while waited < timing.maxWait {
            try? await Task.sleep(for: timing.pollInterval)
            guard !Task.isCancelled else { return nil }
            waited += timing.pollInterval
            switch await Task.detached(operation: { lookup(ip) }).value {
            case .resolved(let mac): return mac
            case .hidden:            return nil
            case .missing:           continue
            }
        }
        guard let trigger, !Task.isCancelled else { return nil }
        await trigger(ip)
        return await Task.detached(operation: { lookup(ip) }).value.mac
    }
}
