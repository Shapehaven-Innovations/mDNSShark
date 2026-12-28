// mDNSSharkTests/TCPSendWindowTests.swift
import Testing
import Foundation
@testable import mDNSShark

@Suite("TCPSendWindow stays in the device's window and resends what is lost")
struct TCPSendWindowTests {
    private let start: UInt32 = 100_001

    private func window(_ size: UInt16, seq: UInt32? = nil, maxPending: Int = 131_072,
                        budget: SendBudget = SendBudget()) -> TCPSendWindow {
        TCPSendWindow(initialSeq: seq ?? start, peerWindow: size, maxPending: maxPending, budget: budget)
    }

    private func bytes(_ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ $0 >> 8) }) }

    private func total(_ segments: [TCPSendWindow.Segment]) -> Int { segments.reduce(0) { $0 + $1.payload.count } }

    @Test func sendsOnlyWithinPeerWindow() {
        let w = window(4000)
        w.enqueue(bytes(10_000))
        let sent = w.segmentsToSend(now: 0)
        #expect(sent.map(\.payload.count) == [1460, 1460, 1080])
        #expect(sent.map(\.seq) == [start, start + 1460, start + 2920])
        #expect(w.segmentsToSend(now: 0).isEmpty)
    }

    @Test func ackFreesWindowAndDropsSegments() {
        let data = bytes(10_000)
        let w = window(4000)
        w.enqueue(data)
        _ = w.segmentsToSend(now: 0)
        #expect(w.acknowledge(ack: start + 2920, window: 4000, now: 0.1) == .advanced(bytes: 2920))
        let next = w.segmentsToSend(now: 0.1)
        #expect(total(next) == 2920)
        #expect(next.first?.payload == data[4000..<5460])
        #expect(w.pendingBytes == 7080)
    }

    @Test func retransmitsFirstUnackedAfterRTO() {
        let w = window(65_535)
        w.enqueue(bytes(3000))
        let sent = w.segmentsToSend(now: 0)
        #expect(w.retransmissions(now: 0.9).isEmpty)
        #expect(w.retransmissions(now: 1.0) == [sent[0]])
        #expect(w.retries == 1)
        #expect(w.nextDeadline == 3.0)
    }

    // Several lost segments cost one timeout, not one each.
    @Test func ackShortOfTheLossResendsTheNextGapAtOnce() {
        let w = window(65_535)
        w.enqueue(bytes(4380))
        let sent = w.segmentsToSend(now: 0)
        #expect(w.retransmissions(now: 1) == [sent[0]])
        w.acknowledge(ack: start + 1460, window: 65_535, now: 1.01)
        #expect(w.retransmissions(now: 1.01) == [sent[1]])
        w.acknowledge(ack: start + 4380, window: 65_535, now: 1.02)
        #expect(w.retransmissions(now: 1.02).isEmpty)
        #expect(w.isDrained)
        #expect(w.nextDeadline == nil)
    }

    @Test func givesUpAfterSixRetries() {
        let w = window(65_535)
        w.enqueue(bytes(100))
        _ = w.segmentsToSend(now: 0)
        for time in [1.0, 3, 7, 15, 23, 31] {
            #expect(w.nextDeadline == time)
            #expect(w.retransmissions(now: time).count == 1)
            #expect(!w.gaveUp)
        }
        #expect(w.retransmissions(now: 39).isEmpty)
        #expect(w.gaveUp)
        #expect(w.nextDeadline == nil)
    }

    @Test func resetSequenceIsSndUnaAfterGiveUp() {
        let w = window(65_535)
        w.enqueue(bytes(5000))
        _ = w.segmentsToSend(now: 0)
        #expect(w.controlSequence == start + 5000)
        while let deadline = w.nextDeadline { _ = w.retransmissions(now: deadline) }
        #expect(w.gaveUp)
        #expect(w.controlSequence == start)
    }

    @Test func threeDuplicateAcksRetransmitOnce() {
        let w = window(65_535)
        w.enqueue(bytes(5000))
        let sent = w.segmentsToSend(now: 0)
        var resent: [TCPSendWindow.Segment] = []
        for _ in 0..<10 {
            #expect(w.acknowledge(ack: start, window: 65_535, now: 0.1) == .duplicate)
            resent += w.retransmissions(now: 0.1)
        }
        #expect(resent == [sent[0]])
    }

    @Test func duplicateAckNeedsUnchangedWindow() {
        let w = window(60_000)
        w.enqueue(bytes(5000))
        _ = w.segmentsToSend(now: 0)
        for size: UInt16 in [50_000, 40_000, 30_000, 20_000] {
            #expect(w.acknowledge(ack: start, window: size, now: 0.1) == .windowUpdate)
        }
        #expect(w.peerWindow == 20_000)
        #expect(w.retransmissions(now: 0.1).isEmpty)
    }

    @Test func segmentsWithPayloadAreNotDuplicateAcks() {
        let w = window(60_000)
        w.enqueue(bytes(5000))
        _ = w.segmentsToSend(now: 0)
        for _ in 0..<5 { w.acknowledge(ack: start, window: 60_000, isPure: false, now: 0.1) }
        #expect(w.retransmissions(now: 0.1).isEmpty)
    }

    @Test func zeroWindowSendsOneByteProbe() {
        let w = window(0)
        w.enqueue(bytes(100))
        #expect(w.segmentsToSend(now: 0).isEmpty)
        let probe = w.retransmissions(now: 1)
        #expect(probe.map(\.payload.count) == [1])
        #expect(w.controlSequence == start)
        w.acknowledge(ack: start + 1, window: 65_535, now: 1.1)
        #expect(w.retransmissions(now: 1.1).isEmpty)
        #expect(total(w.segmentsToSend(now: 1.1)) == 99)
    }

    @Test func refusedProbeIsResentWhenTheWindowOpens() {
        let w = window(0)
        w.enqueue(bytes(100))
        _ = w.segmentsToSend(now: 0)
        let probe = w.retransmissions(now: 1)
        w.acknowledge(ack: start, window: 0, now: 1.1)
        #expect(w.retransmissions(now: 1.1).isEmpty)
        w.acknowledge(ack: start, window: 1000, now: 2)
        #expect(w.retransmissions(now: 2) == probe)
        #expect(total(w.segmentsToSend(now: 2)) == 99)
    }

    @Test func answeredProbesNeverGiveUpAndUnansweredOnesDo() {
        let answered = window(0), silent = window(0)
        for w in [answered, silent] {
            w.enqueue(bytes(100))
            _ = w.segmentsToSend(now: 0)
        }
        for _ in 0..<50 {
            guard let deadline = answered.nextDeadline else { break }
            #expect(answered.retransmissions(now: deadline).map(\.payload.count) == [1])
            answered.acknowledge(ack: start, window: 0, now: deadline)
        }
        #expect(!answered.gaveUp)
        while let deadline = silent.nextDeadline { _ = silent.retransmissions(now: deadline) }
        #expect(silent.gaveUp)
    }

    @Test func shrunkWindowTrimsTheRetransmission() {
        let w = window(5000)
        w.enqueue(bytes(5000))
        _ = w.segmentsToSend(now: 0)
        w.acknowledge(ack: start, window: 500, now: 0.1)
        #expect(w.controlSequence == start + 500)
        #expect(w.retransmissions(now: 1).map(\.payload.count) == [500])
    }

    @Test func finWaitsForDataAndConsumesOneSequence() {
        let w = window(1000)
        w.enqueue(bytes(1500))
        w.enqueueFIN()
        #expect(w.segmentsToSend(now: 0).contains { $0.fin } == false)
        w.acknowledge(ack: start + 1000, window: 500, now: 0.1)
        // The last 500 bytes fill the window, so the FIN still waits.
        #expect(w.segmentsToSend(now: 0.1).map(\.fin) == [false])
        w.acknowledge(ack: start + 1500, window: 1000, now: 0.2)
        let fin = w.segmentsToSend(now: 0.2)
        #expect(fin == [.init(seq: start + 1500, payload: Data(), fin: true)])
        #expect(!w.isDrained)
        #expect(w.retransmissions(now: 1.2) == fin)
        #expect(w.controlSequence == start + 1501)
        #expect(w.acknowledge(ack: start + 1501, window: 1000, now: 1.3) == .advanced(bytes: 1))
        #expect(w.isDrained)
        #expect(w.controlSequence == start + 1501)
        #expect(w.nextDeadline == nil)
    }

    @Test func finAloneIsTheProbeOfAClosedWindow() {
        let w = window(0)
        w.enqueueFIN()
        #expect(w.segmentsToSend(now: 0).isEmpty)
        #expect(w.retransmissions(now: 1) == [.init(seq: start, payload: Data(), fin: true)])
        w.acknowledge(ack: start + 1, window: 0, now: 1.1)
        #expect(w.isDrained)
    }

    @Test func resetWaitsForTheLastByte() {
        let budget = SendBudget()
        let w = window(1000, budget: budget)
        w.enqueue(bytes(1500))
        _ = w.segmentsToSend(now: 0)
        w.enqueueReset()
        #expect(!w.mustReset)
        #expect(w.nextDeadline == 1)
        w.acknowledge(ack: start + 1000, window: 1000, now: 0.1)
        #expect(w.segmentsToSend(now: 0.1).map(\.payload.count) == [500])
        #expect(!w.mustReset)
        w.acknowledge(ack: start + 1500, window: 1000, now: 0.2)
        #expect(w.segmentsToSend(now: 0.2).isEmpty)
        #expect(w.mustReset)
        #expect(w.controlSequence == start + 1500)
        #expect(budget.used == 0)
    }

    @Test func giveUpResetsWithoutWaitingForData() {
        let w = window(1000)
        w.enqueue(bytes(1500))
        _ = w.segmentsToSend(now: 0)
        w.enqueueReset()
        while let deadline = w.nextDeadline { _ = w.retransmissions(now: deadline) }
        #expect(w.mustReset)
        #expect(w.controlSequence == start)
    }

    @Test func wrapsAroundSequenceSpace() {
        let w = window(65_535, seq: 0xFFFF_FF00)
        w.enqueue(bytes(3000))
        w.enqueueFIN()
        #expect(w.segmentsToSend(now: 0).map(\.seq) == [0xFFFF_FF00, 1204, 2664, 2744])
        #expect(w.acknowledge(ack: 1204, window: 65_535, now: 0.1) == .advanced(bytes: 1460))
        #expect(w.acknowledge(ack: 0xFFFF_FF00, window: 65_535, now: 0.1) == .old)
        #expect(w.acknowledge(ack: 2745, window: 65_535, now: 0.2) == .advanced(bytes: 1541))
        #expect(w.isDrained)
    }

    @Test func oldAndAheadAcksAreIgnored() {
        let w = window(4000)
        w.enqueue(bytes(3000))
        _ = w.segmentsToSend(now: 0)
        #expect(w.acknowledge(ack: start &- 1, window: 9, now: 0) == .old)
        #expect(w.acknowledge(ack: start + 3001, window: 9, now: 0) == .ahead)
        #expect(w.peerWindow == 4000)
        #expect(w.pendingBytes == 3000)
    }

    @Test func canAcceptFallsAndRecovers() {
        let w = window(0, maxPending: 4096)
        #expect(w.canAccept)
        w.enqueue(bytes(5000))
        _ = w.segmentsToSend(now: 0)
        #expect(!w.canAccept)
        w.acknowledge(ack: start, window: 65_535, now: 0.1)
        _ = w.segmentsToSend(now: 0.1)
        w.acknowledge(ack: start + 5000, window: 65_535, now: 0.2)
        #expect(w.canAccept)
    }

    @Test func sharedBudgetStopsEverySessionWhenFull() {
        let budget = SendBudget(limit: 10_000)
        let all = (0..<3).map { _ in window(0, budget: budget) }
        for w in all {
            #expect(w.canAccept)
            w.enqueue(bytes(4000))
        }
        #expect(all.allSatisfy { !$0.canAccept })
        // An empty session has no ACK coming that could resume it, so it is never stopped.
        #expect(window(0, budget: budget).canAccept)
        all[0].acknowledge(ack: start, window: 65_535, now: 0)
        _ = all[0].segmentsToSend(now: 0)
        all[0].acknowledge(ack: start + 4000, window: 65_535, now: 0)
        #expect(all.allSatisfy { $0.canAccept })
    }

    @Test func releaseOnAckNeverGoesNegative() {
        let budget = SendBudget(limit: 10)
        budget.reserve(5)
        budget.release(8)
        #expect(budget.used == 0)
        budget.reserve(10)
        #expect(!budget.hasRoom)
    }

    @Test func droppingAWindowReturnsItsBudget() {
        let budget = SendBudget()
        var w: TCPSendWindow? = window(3000, budget: budget)
        w?.enqueue(bytes(9000))
        _ = w?.segmentsToSend(now: 0)
        w?.acknowledge(ack: start + 1460, window: 3000, now: 0)
        #expect(budget.used == 7540)
        w = nil
        #expect(budget.used == 0)
    }

    @Test func slowReaderDeliversEverythingInOrder() {
        var run = SlowPhoneSimulation(seed: 7, initialSeq: 1, source: bytes(1_000_000), capacity: 20_000,
                                      dropPercent: 1, budget: SendBudget())
        run.run()
        #expect(run.failures.isEmpty)
        #expect(run.isIntact)
        #expect(run.retransmitted > 0)
    }

    // Drops, delays that reorder, duplicates, a reader that stops for a while, and sequence wrap.
    @Test(arguments: 0..<60)
    func randomLossySlowPhoneGetsEveryByteOnce(seed: Int) {
        var random = SeededGenerator(seed: UInt64(seed) &+ 1000)
        let budget = SendBudget()
        let size = Int.random(in: 0...250_000, using: &random)
        let source = Data((0..<size).map { _ in UInt8.random(in: 0...255, using: &random) })
        // Even seeds wrap inside the transfer.
        let seq = seed.isMultiple(of: 2) ? 0 &- UInt32.random(in: 0...UInt32(size), using: &random)
                                         : UInt32.random(in: 0...UInt32.max, using: &random)
        do {
            var run = SlowPhoneSimulation(seed: UInt64(seed), initialSeq: seq, source: source,
                                          capacity: Int.random(in: 1000...65_535, using: &random),
                                          dropPercent: seed % 12, budget: budget)
            run.run()
            #expect(run.failures.isEmpty)
            #expect(run.isIntact)
            #expect(run.finSeen)
        }
        #expect(budget.used == 0)
    }
}

struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    // SplitMix64.
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// Drives a `TCPSendWindow` the way the relay does, against a phone with a bounded receive buffer and a bad link.
/// Positions are byte offsets from `initialSeq`, so the checks do not reuse the wrapping arithmetic under test.
private struct SlowPhoneSimulation {
    struct Ack { let ack: Int; let window: Int }

    let source: Data
    private(set) var received = Data()
    private(set) var finSeen = false
    private(set) var failures: [String] = []
    private(set) var retransmitted = 0
    /// A Bool, because the test library takes minutes to describe two large unequal `Data` values.
    var isIntact: Bool { received == source }

    private let initialSeq: UInt32
    private let capacity: Int
    private let dropPercent: Int
    private let budget: SendBudget
    private let window: TCPSendWindow
    private var random: SeededGenerator
    private var toPhone: [(due: Int, segment: TCPSendWindow.Segment)] = []
    private var toRelay: [(due: Int, ack: Ack)] = []
    private var early: [Int: TCPSendWindow.Segment] = [:]
    private var unread = 0
    private var pausedUntil = 0
    private var fed = 0
    private var highestSent = 0
    /// The furthest offset any delivered ACK allowed, and whether the last one closed the window.
    private var allowedEnd: Int
    private var advertised: Int
    private var tick = 0
    private var now: TimeInterval { Double(tick) * 0.02 }

    init(seed: UInt64, initialSeq: UInt32, source: Data, capacity: Int, dropPercent: Int, budget: SendBudget) {
        self.source = source
        self.initialSeq = initialSeq
        self.capacity = capacity
        self.dropPercent = dropPercent
        self.budget = budget
        random = SeededGenerator(seed: seed)
        allowedEnd = capacity
        advertised = capacity
        window = TCPSendWindow(initialSeq: initialSeq, peerWindow: UInt16(capacity), budget: budget)
    }

    mutating func run() {
        while !window.isDrained || fed < source.count || !finSeen {
            guard tick < 200_000, !window.gaveUp, failures.isEmpty else {
                failures.append("stopped at tick \(tick), gaveUp \(window.gaveUp), fed \(fed), got \(received.count)")
                return
            }
            feed()
            pump()
            deliverToPhone()
            readInApp()
            deliverToRelay()
            tick += 1
        }
        if window.nextDeadline != nil { failures.append("a drained window still has a deadline") }
        if budget.used != 0 { failures.append("budget holds \(budget.used) after draining") }
    }

    private mutating func feed() {
        if fed < source.count, window.canAccept {
            let count = min(source.count - fed, Int.random(in: 1...65_535, using: &random))
            window.enqueue(source.subdata(in: fed..<fed + count))
            fed += count
        }
        if fed == source.count { window.enqueueFIN() }
    }

    private mutating func pump() {
        for segment in window.retransmissions(now: now) + window.segmentsToSend(now: now) {
            check(segment)
            transmit(segment)
        }
        if !window.isDrained, !window.gaveUp, window.nextDeadline == nil {
            failures.append("unacknowledged data without a deadline at tick \(tick)")
        }
    }

    private mutating func check(_ segment: TCPSendWindow.Segment) {
        let offset = Int(segment.seq &- initialSeq)
        let length = max(segment.payload.count, segment.fin ? 1 : 0)
        if offset + length > allowedEnd, !(length == 1 && advertised == 0) {
            failures.append("sent \(offset)+\(length) past \(allowedEnd)")
        }
        if segment.payload.count > 1460 { failures.append("segment over the MSS") }
        if segment.fin, offset != source.count { failures.append("FIN at \(offset)") }
        if offset < highestSent { retransmitted += 1 }
        highestSent = max(highestSent, offset + length)
    }

    private func lost(_ random: inout SeededGenerator) -> Bool { Int.random(in: 0..<100, using: &random) < dropPercent }

    private mutating func transmit(_ segment: TCPSendWindow.Segment) {
        if lost(&random) { return }
        toPhone.append((tick + Int.random(in: 0...3, using: &random), segment))
        if lost(&random) { toPhone.append((tick + Int.random(in: 0...9, using: &random), segment)) }
    }

    private mutating func deliverToPhone() {
        let due = toPhone.filter { $0.due <= tick }
        toPhone.removeAll { $0.due <= tick }
        for (_, segment) in due {
            receive(segment)
            sendAck()
        }
    }

    private mutating func receive(_ segment: TCPSendWindow.Segment) {
        let offset = Int(segment.seq &- initialSeq)
        // Out-of-window segments are dropped, as a real stack does.
        guard offset + segment.payload.count <= received.count + capacity - unread else { return }
        early[offset] = segment
        while let key = early.keys.filter({ $0 <= received.count }).min(), let next = early.removeValue(forKey: key) {
            let fresh = next.payload.dropFirst(received.count - key)
            received.append(contentsOf: fresh)
            unread += fresh.count
            if next.fin, key == received.count { finSeen = true }
        }
    }

    private mutating func sendAck() {
        if lost(&random) { return }
        let ack = Ack(ack: received.count + (finSeen ? 1 : 0), window: capacity - unread)
        toRelay.append((tick + Int.random(in: 0...3, using: &random), ack))
        if lost(&random) { toRelay.append((tick + Int.random(in: 0...9, using: &random), ack)) }
    }

    private mutating func readInApp() {
        guard tick >= pausedUntil else { return }
        if Int.random(in: 0..<200, using: &random) == 0 { pausedUntil = tick + Int.random(in: 1...2000, using: &random) }
        let wasClosed = capacity - unread < 1460
        unread -= min(unread, Int.random(in: 0...6000, using: &random))
        if wasClosed, capacity - unread >= 1460 || unread == 0 { sendAck() }
    }

    private mutating func deliverToRelay() {
        let due = toRelay.filter { $0.due <= tick }
        toRelay.removeAll { $0.due <= tick }
        for (_, item) in due {
            let result = window.acknowledge(ack: initialSeq &+ UInt32(item.ack), window: UInt16(item.window), now: now)
            if result == .ahead { failures.append("ACK \(item.ack) judged ahead") }
            if result != .old {
                allowedEnd = max(allowedEnd, item.ack + item.window)
                advertised = item.window
            }
            pump()
        }
    }
}
