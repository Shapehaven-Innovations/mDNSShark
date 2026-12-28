// PacketTunnel/TeardownAckGate.swift
import Foundation

/// Decides whether a device segment arriving after its session was torn down gets an ACK (#36).
/// New sequence ranges always do; a repeat does only after a retransmit-sized gap, in case the first ACK was lost.
struct TeardownAckGate {
    /// Below a real TCP retransmit timeout, far above the microsecond spacing of the repeats in #36.
    static let retransmitGap: TimeInterval = 0.1

    private var highestAcked: UInt32?
    private var lastAnswer: TimeInterval = 0

    /// `now` is a monotonic time in seconds, such as `ProcessInfo.systemUptime`.
    mutating func shouldAck(seq: UInt32, consumed: UInt32, now: TimeInterval) -> Bool {
        let next = seq &+ consumed
        let isNew = highestAcked.map { next != $0 && next &- $0 < 0x8000_0000 } ?? true
        guard isNew || now - lastAnswer >= Self.retransmitGap else { return false }
        if isNew { highestAcked = next }
        lastAnswer = now
        return true
    }
}
