// PacketTunnel/TeardownAckGate.swift
import Foundation

/// Decides whether a device segment that arrives after its session is already
/// torn down still needs a synthetic ACK.
///
/// A device retransmits its FIN until it sees an ack for it, and every retry
/// arrives with the same sequence number. Answering each one sent an identical
/// ACK to the device and recorded an identical pcap frame for it — issue #36 had
/// 7,930 device ACK|FIN records and 7,927 peer ACK records in 0.365 s. One ack
/// per covered sequence range is enough; a repeat of it is a retransmit.
struct TeardownAckGate {
    private var lastAckedSeq: UInt32?

    /// True when the range `seq ..< seq + consumed` has not been acked yet,
    /// false when the segment only retransmits one that was.
    mutating func shouldAck(seq: UInt32, consumed: UInt32) -> Bool {
        let next = seq &+ consumed
        defer { lastAckedSeq = next }
        guard let last = lastAckedSeq else { return true }
        return next != last && next &- last < 0x8000_0000
    }
}
