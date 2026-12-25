// mDNSSharkTests/TeardownAckGateTests.swift
import Testing
import Foundation
@testable import mDNSShark

@Suite("TeardownAckGate acks each device sequence range once")
struct TeardownAckGateTests {

    // The #36 capture: the device retransmitted the same FIN (seq 3405851552,
    // payload empty, so consumed 1) thousands of times in 0.365 s and every one
    // of them was answered.
    @Test func repeatedFinIsAckedOnce() {
        var gate = TeardownAckGate()
        let finSeq: UInt32 = 3_405_851_552
        let acks = (0..<100).map { _ in gate.shouldAck(seq: finSeq, consumed: 1) }
        #expect(acks.filter { $0 }.count == 1)
        #expect(acks.first == true)
    }

    @Test func newSequenceIsStillAcked() {
        var gate = TeardownAckGate()
        #expect(gate.shouldAck(seq: 1000, consumed: 1))
        #expect(gate.shouldAck(seq: 1000, consumed: 1) == false)
        // A later data segment the device had not had acked yet.
        #expect(gate.shouldAck(seq: 1001, consumed: 200))
        #expect(gate.shouldAck(seq: 1001, consumed: 200) == false)
    }

    // A data segment and its FIN coalesced into one packet consumes both.
    @Test func coalescedDataAndFinIsAckedByCoveredRange() {
        var gate = TeardownAckGate()
        #expect(gate.shouldAck(seq: 500, consumed: 101))
        // The bare FIN alone, retransmitted afterwards, covers the same end.
        #expect(gate.shouldAck(seq: 600, consumed: 1) == false)
    }

    @Test func sequenceNumbersWrappingAroundUInt32MaxAreHandled() {
        var gate = TeardownAckGate()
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
        var gate = TeardownAckGate()
        #expect(gate.shouldAck(seq: 0, consumed: 0))
        #expect(gate.shouldAck(seq: 0, consumed: 0) == false)
    }

    // A brand new session gets its own gate, so its first FIN is acked.
    @Test func freshGateAcksAgain() {
        var storm = TeardownAckGate()
        _ = storm.shouldAck(seq: 42, consumed: 1)
        #expect(storm.shouldAck(seq: 42, consumed: 1) == false)
        var nextSession = TeardownAckGate()
        #expect(nextSession.shouldAck(seq: 42, consumed: 1))
    }
}
