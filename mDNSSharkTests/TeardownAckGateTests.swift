// mDNSSharkTests/TeardownAckGateTests.swift
import Testing
import Foundation
@testable import mDNSShark

@Suite("TeardownAckGate acks a range once, and again after a retransmit-sized gap")
struct TeardownAckGateTests {

    // #expect cannot call a mutating method on a struct, so the tests hold the gate in a class.
    private final class Gate {
        private var gate = TeardownAckGate()
        func shouldAck(seq: UInt32, consumed: UInt32, now: TimeInterval = 0) -> Bool {
            gate.shouldAck(seq: seq, consumed: consumed, now: now)
        }
    }

    // The #36 capture: the device retransmitted the same FIN (seq 3405851552,
    // payload empty, so consumed 1) thousands of times in 0.365 s and every one
    // of them was answered.
    @Test func repeatedFinIsAckedOnce() {
        let gate = Gate()
        let finSeq: UInt32 = 3_405_851_552
        let acks = (0..<100).map { _ in gate.shouldAck(seq: finSeq, consumed: 1) }
        #expect(acks.filter { $0 }.count == 1)
        #expect(acks.first == true)
    }

    @Test func newSequenceIsStillAcked() {
        let gate = Gate()
        #expect(gate.shouldAck(seq: 1000, consumed: 1))
        #expect(gate.shouldAck(seq: 1000, consumed: 1) == false)
        // A later data segment the device had not had acked yet.
        #expect(gate.shouldAck(seq: 1001, consumed: 200))
        #expect(gate.shouldAck(seq: 1001, consumed: 200) == false)
    }

    // A data segment and its FIN coalesced into one packet consumes both.
    @Test func coalescedDataAndFinIsAckedByCoveredRange() {
        let gate = Gate()
        #expect(gate.shouldAck(seq: 500, consumed: 101))
        // The bare FIN alone, retransmitted afterwards, covers the same end.
        #expect(gate.shouldAck(seq: 600, consumed: 1) == false)
    }

    @Test func sequenceNumbersWrappingAroundUInt32MaxAreHandled() {
        let gate = Gate()
        let nearMax: UInt32 = .max - 10
        #expect(gate.shouldAck(seq: nearMax, consumed: 5))
        #expect(gate.shouldAck(seq: nearMax, consumed: 5) == false)
        // Wrapped past zero: still a new range, not an ancient one.
        #expect(gate.shouldAck(seq: 0, consumed: 1))
        #expect(gate.shouldAck(seq: 0, consumed: 1) == false)
        // A retransmit from before the wrap is behind the last ack.
        #expect(gate.shouldAck(seq: nearMax, consumed: 5) == false)
    }

    @Test func firstCallAlwaysAcksEvenForZeroSequence() {
        let gate = Gate()
        #expect(gate.shouldAck(seq: 0, consumed: 0))
        #expect(gate.shouldAck(seq: 0, consumed: 0) == false)
    }

    // A brand new session gets its own gate, so its first FIN is acked.
    @Test func freshGateAcksAgain() {
        let storm = Gate()
        _ = storm.shouldAck(seq: 42, consumed: 1)
        #expect(storm.shouldAck(seq: 42, consumed: 1) == false)
        let nextSession = Gate()
        #expect(nextSession.shouldAck(seq: 42, consumed: 1))
    }

    // The first ACK can be lost, so a real retransmit must be answered again.
    @Test func retransmitAfterGapIsAckedAgain() {
        let gate = Gate()
        #expect(gate.shouldAck(seq: 10, consumed: 1, now: 5))
        #expect(gate.shouldAck(seq: 10, consumed: 1, now: 5.05) == false)
        #expect(gate.shouldAck(seq: 10, consumed: 1, now: 5.25))
        #expect(gate.shouldAck(seq: 10, consumed: 1, now: 5.26) == false)
    }

    // An older segment must not move the mark back and restart the storm.
    @Test func olderSegmentDoesNotReopenTheGate() {
        let gate = Gate()
        var acks = 0
        for step in 0..<100 {
            let now = 5 + Double(step) * 0.000_002
            if gate.shouldAck(seq: 10, consumed: 1, now: now) { acks += 1 }
            if gate.shouldAck(seq: 5, consumed: 1, now: now) { acks += 1 }
        }
        #expect(acks == 1)
    }
}
