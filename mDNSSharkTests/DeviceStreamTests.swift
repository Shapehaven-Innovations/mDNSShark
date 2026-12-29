// mDNSSharkTests/DeviceStreamTests.swift
import Testing
import Foundation
import os
@testable import mDNSShark

@Suite("DeviceStream delivers everything to a slow device and ends connections cleanly", .timeLimit(.minutes(1)))
struct DeviceStreamTests {
    /// What the stream sent, and a clock the test moves. Locked because `write` blocks a second thread.
    private final class Harness: @unchecked Sendable {
        private let lock = NSLock()
        private var sent: [DeviceStream.Packet] = []
        private var time: TimeInterval = 1000
        let budget = SendBudget()
        private(set) var stream: DeviceStream!

        init(window: UInt16 = 65_535) {
            stream = DeviceStream(clientISN: 499, synWindow: window, mss: 1460, budget: budget,
                                  queue: DispatchQueue(label: "test"), clock: { self.lock.withLock { self.time } },
                                  send: { packets in self.lock.withLock { self.sent += packets } })
        }

        func advance(_ seconds: TimeInterval) { lock.withLock { time += seconds } }
        func take() -> [DeviceStream.Packet] { lock.withLock { defer { sent = [] }; return sent } }

        @discardableResult
        func device(_ flags: UInt8, seq: UInt32 = 500, ack: UInt32 = 100_001, window: UInt16 = 65_535,
                    _ payload: Data = Data()) -> DeviceStream.Outcome {
            stream.receive(.init(seq: seq, ack: ack, window: window, flags: flags, payload: payload))
        }
    }

    private let ack: UInt8 = 0x10, fin: UInt8 = 0x11, rst: UInt8 = 0x04, syn: UInt8 = 0x02

    private func bytes(_ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ $0 >> 8) }) }

    @Test func repeatedSYNGetsTheSameAnswer() {
        let h = Harness()
        h.stream.sendSYNACK()
        #expect(h.device(syn, seq: 499) == .handled)
        let sent = h.take()
        #expect(sent.count == 2 && sent[0] == sent[1])
        #expect(sent[0].seq == 100_000 && sent[0].ack == 500 && sent[0].flags == 0x12)
    }

    @Test func anotherSYNReplacesTheConnection() {
        let h = Harness()
        #expect(h.device(syn, seq: 9000) == .replaced)
        h.stream.write(bytes(10))
        #expect(h.take().isEmpty)
    }

    @Test func staysInsideTheWindowAndFinishesAfterClose() {
        let h = Harness(window: 2000)
        let data = bytes(5000)
        h.stream.write(data)
        h.stream.close()
        var received = Data()
        var finSeq: UInt32?
        for _ in 0..<20 where finSeq == nil {
            let sent = h.take()
            #expect(sent.reduce(0) { $0 + $1.payload.count } <= 2000)
            for packet in sent {
                #expect(packet.seq == 100_001 + UInt32(received.count))
                received += packet.payload
                if packet.flags == fin { finSeq = packet.seq }
            }
            h.device(ack, ack: 100_001 + UInt32(received.count), window: 2000)
        }
        #expect(received == data)
        #expect(finSeq == 105_001)
        h.device(ack, ack: 105_002)
        #expect(h.budget.used == 0)
        h.advance(60)
        #expect(h.stream.isForgettable(after: 60))
    }

    @Test func resendsWhatWasLost() {
        let h = Harness()
        h.stream.write(bytes(100))
        let first = h.take()
        h.stream.timerFired()
        #expect(h.take().isEmpty)
        h.advance(1)
        h.stream.timerFired()
        #expect(h.take().map(\.payload) == first.map(\.payload))
    }

    @Test func theTimerResendsByItself() async {
        let sent = OSAllocatedUnfairLock<[DeviceStream.Packet]>(initialState: [])
        let stream = DeviceStream(clientISN: 499, synWindow: 65_535, mss: 1460, budget: SendBudget(),
                                  queue: DispatchQueue(label: "test"), send: { packets in sent.withLock { $0 += packets } })
        stream.write(bytes(100))
        #expect(sent.withLock { $0.count } == 1)
        for _ in 0..<50 where sent.withLock({ $0.count }) < 2 { try? await Task.sleep(for: .milliseconds(100)) }
        #expect(sent.withLock { $0.count } >= 2)
        stream.abort()
    }

    @Test func writerWaitsForTheDevice() async {
        let h = Harness(window: 1000)
        h.stream.write(bytes(131_072))
        let done = OSAllocatedUnfairLock(initialState: false)
        let writer = Task.detached {
            h.stream.write(Data([1]))
            done.withLock { $0 = true }
        }
        try? await Task.sleep(for: .milliseconds(200))
        #expect(done.withLock { $0 } == false)
        h.device(ack, ack: 101_001, window: 1000)
        await writer.value
        #expect(done.withLock { $0 })
    }

    @Test func closeFreesAWaitingWriter() async {
        let h = Harness(window: 0)
        h.stream.write(bytes(131_072))
        let done = OSAllocatedUnfairLock(initialState: false)
        let writer = Task.detached {
            h.stream.write(Data([1]))
            done.withLock { $0 = true }
        }
        try? await Task.sleep(for: .milliseconds(200))
        #expect(done.withLock { $0 } == false)
        h.stream.close()
        await writer.value
    }

    @Test func nonBlockingWriterIsCalledWhenThereIsRoom() {
        let h = Harness(window: 1000)
        let calls = OSAllocatedUnfairLock(initialState: 0)
        h.stream.write(bytes(10)) { calls.withLock { $0 += 1 } }
        #expect(calls.withLock { $0 } == 1)
        h.stream.write(bytes(140_000)) { calls.withLock { $0 += 1 } }
        #expect(calls.withLock { $0 } == 1)
        var acked: UInt32 = 100_001
        for _ in 0..<12 {
            acked += h.take().reduce(0) { $0 + UInt32($1.payload.count) }
            h.device(ack, ack: acked, window: 1000)
        }
        #expect(calls.withLock { $0 } == 2)
    }

    @Test func deviceDataIsTakenInOrderOnly() {
        let h = Harness()
        h.device(0x18, bytes(10))
        h.device(0x18, bytes(10))            // retransmit
        h.device(0x18, seq: 520, bytes(10))  // gap
        #expect(h.take().map(\.ack) == [510, 510, 510])
        #expect(h.stream.peekInbound(atLeast: 6, timeout: 0) == bytes(10))
        #expect(h.stream.takeInbound(timeout: 0) == bytes(10))
        #expect(h.stream.takeInbound(timeout: 0) == nil)
    }

    @Test func windowShrinksWhileBytesWaitAndReopens() {
        let h = Harness()
        let chunk = bytes(1024)
        var seq: UInt32 = 500
        for _ in 0..<257 {
            h.device(0x18, seq: seq, chunk)
            if seq < 500 + 262_144 { seq += 1024 }
        }
        let last = h.take().last
        #expect(last?.window == 0 && last?.ack == 500 + 262_144)   // the 257th was refused
        #expect(h.stream.takeInbound(timeout: 0)?.count == 262_144)
        #expect(h.take().isEmpty)
        h.stream.finishedInbound(262_144)
        #expect(h.take().map(\.window) == [65_535])
    }

    @Test func closeReopensTheWindowOfABlockedUpload() {
        let h = Harness()
        var seq: UInt32 = 500
        for _ in 0..<256 {
            h.device(0x18, seq: seq, bytes(1024))
            seq += 1024
        }
        #expect(h.take().last?.window == 0)
        h.stream.close()
        #expect(h.take().map(\.window) == [65_535])
        h.stream.finishedInbound(1024)
        h.device(0x18, seq: seq, ack: 100_002, bytes(1024))
        #expect(h.take().map(\.window) == [65_535])
    }

    @Test func deviceFINIsAcknowledgedOnlyWithoutAGap() {
        let h = Harness()
        #expect(h.device(fin, seq: 510) == .handled)
        #expect(h.take().map(\.ack) == [500])
        #expect(h.device(fin, bytes(10)) == .deviceFinished)
        #expect(h.take().last?.ack == 511)
        h.stream.close()
        let sent = h.take()
        #expect(sent.map(\.flags) == [fin] && sent.first?.ack == 511)
    }

    @Test func lastBytesBeforeTheFINAreStillHandedOut() {
        let h = Harness()
        h.device(ack, bytes(10))
        #expect(h.device(fin, seq: 510, bytes(20)) == .deviceFinished)
        #expect(!h.stream.isInboundFinished)
        #expect(h.stream.takeInbound(timeout: 0) == bytes(10) + bytes(20))
        #expect(h.stream.isInboundFinished)
        // The end is known, so there is nothing to wait for.
        let began = Date()
        #expect(h.stream.takeInbound(timeout: 20) == nil)
        #expect(Date().timeIntervalSince(began) < 10)
    }

    @Test func aFINFreesAWaitingReader() async {
        let h = Harness()
        let reader = Task.detached { h.stream.takeInbound(timeout: 40) }
        try? await Task.sleep(for: .milliseconds(200))
        let began = Date()
        h.device(fin)
        #expect(await reader.value == nil)
        #expect(Date().timeIntervalSince(began) < 10)
    }

    @Test func afterItsFINTheDeviceStillReceivesButSendsNothingNew() {
        let h = Harness()
        h.device(fin, bytes(10))
        _ = h.take()
        #expect(h.device(fin, bytes(10)) == .handled)
        #expect(h.device(ack, seq: 511, bytes(5)) == .handled)
        #expect(h.device(fin, seq: 511) == .handled)
        #expect(h.take().allSatisfy { $0.ack == 511 && $0.payload.isEmpty })
        #expect(h.stream.takeInbound(timeout: 0) == bytes(10))
        h.stream.write(bytes(30))
        #expect(h.take().map(\.payload) == [bytes(30)])
    }

    /// An app that closes with a reply unread sends its FIN and then a RST. What it sent before still counts.
    @Test func resetAfterTheFINKeepsTheLastBytesAndSendsNothing() {
        let h = Harness(window: 100)
        h.stream.write(bytes(5000))
        h.device(fin, bytes(10))
        _ = h.take()
        #expect(h.device(rst, seq: 511) == .handled)
        #expect(h.budget.used == 0)
        #expect(h.stream.takeInbound(timeout: 0) == bytes(10))
        #expect(h.stream.isInboundFinished)
        h.stream.finishedInbound(10)
        h.stream.write(bytes(10))
        h.stream.close()
        h.advance(60)
        h.stream.timerFired()
        #expect(h.take().isEmpty)
        #expect(h.stream.isForgettable(after: 60))
    }

    @Test func deviceFINAfterOursIsAnsweredOnce() {
        let h = Harness()
        h.stream.close()
        _ = h.take()
        for _ in 0..<50 { #expect(h.device(fin, ack: 100_002) == .handled) }
        #expect(h.take().map(\.ack) == [501])
    }

    @Test func resetEndsEverything() {
        let h = Harness(window: 100)
        h.stream.write(bytes(5000))
        _ = h.take()
        #expect(h.device(rst) == .deviceClosed)
        h.stream.close()
        h.advance(10)
        h.stream.timerFired()
        #expect(h.take().isEmpty)
        #expect(h.budget.used == 0)
    }

    @Test func silentDeviceGetsAResetAndTheOwnerIsTold() {
        let h = Harness()
        let lost = OSAllocatedUnfairLock(initialState: 0)
        h.stream.onLost = { lost.withLock { $0 += 1 } }
        h.stream.write(bytes(100))
        for _ in 0..<12 {
            h.advance(8)
            h.stream.timerFired()
        }
        #expect(h.take().last?.flags == rst)
        #expect(lost.withLock { $0 } == 1)
        #expect(h.budget.used == 0)
    }

    @Test func idleNeedsQuietAndNothingHeld() {
        let h = Harness(window: 10)
        h.stream.write(bytes(20))
        h.advance(100)
        #expect(!h.stream.isIdle(for: 5))
        h.device(ack, ack: 100_011, window: 65_535)
        h.device(ack, ack: 100_021)
        #expect(!h.stream.isIdle(for: 5))
        h.advance(5)
        #expect(h.stream.isIdle(for: 5))
        #expect(!h.stream.isForgettable(after: 5))
    }
}
