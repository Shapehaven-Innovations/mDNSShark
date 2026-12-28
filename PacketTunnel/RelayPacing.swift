// PacketTunnel/RelayPacing.swift
import Foundation

/// Limits the device's bytes handed to an upstream connection that has not finished sending them.
/// The advertised window shrinks to match, so a device that respects it never has a segment refused.
struct UpstreamSendGate {
    static let limit = 262_144
    /// Growth worth telling the device about, half of the largest window.
    static let updateStep = 32_768

    /// The smallest window worth opening again, one full segment.
    static let segment = 1460

    private(set) var unfinished = 0
    private var lastAdvertised = Int(UInt16.max)

    private var space: Int { min(max(Self.limit - unfinished, 0), Int(UInt16.max)) }

    func accepts(_ count: Int) -> Bool { unfinished + count <= Self.limit }

    mutating func began(_ count: Int) { unfinished += count }

    /// True when the device should get an ACK now, because it may be waiting on a window that has since reopened.
    mutating func finished(_ count: Int) -> Bool {
        unfinished -= count
        if lastAdvertised < Self.segment { return space >= Self.segment }
        return space - lastAdvertised >= Self.updateStep
    }

    /// The window for a packet about to be sent.
    mutating func advertise() -> UInt16 {
        lastAdvertised = space
        return UInt16(space)
    }
}

/// Avoids moving a timer on every ACK: one that fires early finds nothing due and is set again.
struct LazyDeadline {
    private var firesAt: TimeInterval?

    /// True when the timer must be set to `deadline` because nothing fires by then.
    mutating func needsTimer(at deadline: TimeInterval) -> Bool {
        if let firesAt, firesAt <= deadline { return false }
        firesAt = deadline
        return true
    }

    mutating func fired() { firesAt = nil }
}
