// mDNSSharkTests/RelayPacingTests.swift
import Testing
import Foundation
@testable import mDNSShark

@Suite("Upstream send limit and lazy timer")
struct RelayPacingTests {
    @Test func windowStaysFullUntilTheLimitIsNear() {
        var gate = UpstreamSendGate()
        #expect(gate.advertise() == 65_535)
        gate.began(UpstreamSendGate.limit - 65_535)
        #expect(gate.advertise() == 65_535)
        gate.began(1000)
        #expect(gate.advertise() == 64_535)
        gate.began(64_535)
        #expect(gate.advertise() == 0)
        #expect(!gate.accepts(1))
    }

    @Test func closedWindowIsAnnouncedOnceASegmentFits() {
        var gate = UpstreamSendGate()
        gate.began(UpstreamSendGate.limit)
        #expect(gate.advertise() == 0)
        let early = gate.finished(1459)
        #expect(!early)
        let reopened = gate.finished(1)
        #expect(reopened)
        #expect(gate.advertise() == 1460)
        let next = gate.finished(1460)
        #expect(!next)
        let grown = gate.finished(32_768 - 1460)
        #expect(grown)
    }

    @Test func fullWindowNeedsNoAnnouncement() {
        var gate = UpstreamSendGate()
        gate.began(100_000)
        _ = gate.advertise()
        let announce = gate.finished(100_000)
        #expect(!announce)
        #expect(gate.unfinished == 0)
    }

    // The device may use any window it was ever given, so nothing inside one may be refused.
    @Test(arguments: 0..<20)
    func nothingInsideAnAdvertisedWindowIsRefused(seed: UInt64) {
        var random = SeededGenerator(seed: seed)
        var gate = UpstreamSendGate()
        var received = 0, edge = 65_535, sending: [Int] = []
        for _ in 0..<5000 {
            if Bool.random(using: &random), edge > received {
                let count = Int.random(in: 1...min(1460, edge - received), using: &random)
                let accepted = gate.accepts(count)
                #expect(accepted)
                gate.began(count)
                sending.append(count)
                received += count
                edge = max(edge, received + Int(gate.advertise()))
            } else if Int.random(in: 0..<3, using: &random) == 0, !sending.isEmpty, gate.finished(sending.removeFirst()) {
                edge = max(edge, received + Int(gate.advertise()))
            }
            #expect(gate.unfinished <= UpstreamSendGate.limit)
            // With nothing left to finish, the device must know it can send.
            if sending.isEmpty { #expect(edge > received) }
        }
    }

    @Test func timerMovesOnlyWhenItWouldFireLate() {
        var timer = LazyDeadline()
        let first = timer.needsTimer(at: 5), later = timer.needsTimer(at: 6), sooner = timer.needsTimer(at: 4)
        #expect(first)
        #expect(!later)
        #expect(sooner)
        timer.fired()
        let again = timer.needsTimer(at: 6)
        #expect(again)
    }

    @Test func unansweredConnectionsMakeRoomOldestFirst() {
        var queue = UnansweredQueue<Int>(limit: 2, timeout: 3)
        // The repeated 1 is the newest again, so 2 goes first.
        let dropped = [1, 2, 1, 3].map { queue.sent($0, now: 0) }
        #expect(dropped == [nil, nil, nil, 2])
        queue.remove(1)
        let afterAnswer = queue.sent(4, now: 1)
        #expect(afterAnswer == nil)
    }

    @Test func unansweredConnectionsExpireAfterTheLastTry() {
        var queue = UnansweredQueue<Int>(limit: 10, timeout: 3)
        _ = queue.sent(1, now: 0)
        _ = queue.sent(2, now: 0)
        _ = queue.sent(1, now: 2)
        let expired = [2.9, 3, 5].map { queue.takeExpired(now: $0) }
        #expect(expired == [[], [2], [1]])
        #expect(queue.isEmpty)
    }
}
