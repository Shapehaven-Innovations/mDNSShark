// PacketTunnel/TCPSendWindow.swift
import Foundation

/// Bytes held across every session of one forwarder, so many slow flows cannot each queue a full per-session budget.
final class SendBudget {
    private let limit: Int
    private let lock = NSLock()
    private var held = 0

    init(limit: Int = 2 << 20) { self.limit = limit }

    func reserve(_ bytes: Int) { lock.withLock { held += bytes } }
    func release(_ bytes: Int) { lock.withLock { held = max(0, held - bytes) } }

    var used: Int { lock.withLock { held } }
    var hasRoom: Bool { used < limit }
}

/// The send side of one device-facing TCP connection: stays inside the device's window, holds bytes until they are
/// acknowledged and says what to resend. Not thread-safe. A class so that dropping it always returns its budget.
///
/// After every change call `retransmissions(now:)`, then `segmentsToSend(now:)`, then look at `mustReset` and `nextDeadline`.
/// `now` is a monotonic time in seconds, such as `ProcessInfo.systemUptime`.
final class TCPSendWindow {
    struct Segment: Equatable {
        let seq: UInt32
        let payload: Data
        let fin: Bool
    }

    enum AckResult: Equatable { case advanced(bytes: Int), duplicate, windowUpdate, old, ahead }

    static let initialRTO: TimeInterval = 1
    static let maxRTO: TimeInterval = 8
    static let maxRetries = 6

    private enum FIN { case none, queued, sent, acknowledged }

    private(set) var sndUna: UInt32
    private(set) var sndNxt: UInt32
    private(set) var peerWindow: Int
    /// The device stopped answering.
    private(set) var gaveUp = false
    private(set) var retries = 0
    private(set) var resetQueued = false

    private let mss: Int
    private let maxPending: Int
    private let budget: SendBudget
    /// `held[acknowledgedPrefix...]` are the bytes from `sndUna` on, sent or not.
    private var held = Data()
    private var acknowledgedPrefix = 0
    private var fin = FIN.none
    private var rto = TCPSendWindow.initialRTO
    /// Nil exactly when nothing is waiting for the device.
    private var timerStart: TimeInterval?
    private var duplicates = 0
    private var resendDue = false
    /// `sndNxt` when loss was noticed: an ACK that stops short of it shows the next gap, which is resent at once (RFC 6582).
    private var recoveryEnd: UInt32?

    init(initialSeq: UInt32, peerWindow: UInt16, mss: Int = 1460, maxPending: Int = 131_072, budget: SendBudget) {
        sndUna = initialSeq
        sndNxt = initialSeq
        self.peerWindow = Int(peerWindow)
        self.mss = mss
        self.maxPending = maxPending
        self.budget = budget
    }

    deinit { budget.release(pendingBytes) }

    /// Sequence numbers sent and not acknowledged, the FIN included.
    var inFlightBytes: Int { Int(sndNxt &- sndUna) }
    /// Bytes held, sent or not, until the device acknowledges them.
    var pendingBytes: Int { held.count - acknowledgedPrefix }
    private var sentBytes: Int { inFlightBytes - (fin == .sent ? 1 : 0) }

    /// A session holding nothing may always read once: it has no ACK coming that could resume it when other sessions free the budget.
    var canAccept: Bool { pendingBytes == 0 || (pendingBytes < maxPending && budget.hasRoom) }
    var isDrained: Bool { pendingBytes == 0 && (fin == .none || fin == .acknowledged) }

    /// The connection is over: send a RST at `controlSequence`, then drop this object.
    var mustReset: Bool { gaveUp || (resetQueued && isDrained) }

    /// Sequence number for a segment without payload (ACK or RST). The device drops one outside its window, so this
    /// stops at the window's edge, and at the last acknowledged byte after giving up.
    var controlSequence: UInt32 { gaveUp ? sndUna : sndUna &+ UInt32(min(inFlightBytes, peerWindow)) }

    /// When `retransmissions(now:)` next has something to do. Non-nil whenever data or a FIN is unacknowledged.
    var nextDeadline: TimeInterval? { gaveUp ? nil : timerStart.map { $0 + rto } }

    func enqueue(_ data: Data) {
        guard !data.isEmpty, fin == .none, !gaveUp else { return }
        held.append(data)
        budget.reserve(data.count)
    }

    func enqueueFIN() {
        if fin == .none { fin = .queued }
    }

    /// Ends the connection with a RST instead of a FIN, once the device has every byte held.
    func enqueueReset() { resetQueued = true }

    /// New segments that fit the device's window; the FIN only after all data.
    func segmentsToSend(now: TimeInterval) -> [Segment] {
        guard !gaveUp else { return [] }
        var segments: [Segment] = []
        while true {
            let count = min(mss, pendingBytes - sentBytes, peerWindow - inFlightBytes)
            guard count > 0 else { break }
            segments.append(sendNext(count, now: now))
        }
        if fin == .queued, sentBytes == pendingBytes, inFlightBytes < peerWindow {
            segments.append(sendNext(0, now: now))
        }
        if timerStart == nil, !isDrained { timerStart = now }
        return segments
    }

    /// Takes the ack and window of any device segment with the ACK flag. `isPure` is false when it has payload or a FIN,
    /// because only bare ACKs count as duplicates (RFC 5681).
    @discardableResult
    func acknowledge(ack: UInt32, window: UInt16, isPure: Bool = true, now: TimeInterval) -> AckResult {
        let advance = ack &- sndUna
        guard advance < 0x8000_0000 else { return .old }
        guard Int(advance) <= inFlightBytes else { return .ahead }

        let opened = peerWindow == 0 && window > 0
        let changed = peerWindow != Int(window)
        peerWindow = Int(window)

        if advance > 0 {
            dropAcknowledged(Int(advance))
            restartTimer(now)
            duplicates = 0
            if let end = recoveryEnd {
                let left = end &- sndUna
                if left == 0 || left >= 0x8000_0000 { recoveryEnd = nil } else { resendDue = true }
            }
            return .advanced(bytes: Int(advance))
        }

        if opened {
            // Whatever is in flight met a closed window and was dropped.
            restartTimer(now)
            resendDue = inFlightBytes > 0
        }
        // A device that answers probes is alive, however long its app takes to read.
        if window == 0 { retries = 0 }
        if changed { return .windowUpdate }
        if isPure, window > 0, inFlightBytes > 0 {
            duplicates += 1
            if duplicates == 3 { resendDue = true }
        }
        return .duplicate
    }

    /// The first unacknowledged segment when it timed out or was reported missing, or a one-byte probe of a closed window.
    func retransmissions(now: TimeInterval) -> [Segment] {
        guard !gaveUp, let start = timerStart else { return [] }
        if now >= start + rto {
            guard retries < Self.maxRetries else {
                gaveUp = true
                return []
            }
            retries += 1
            rto = min(rto * 2, Self.maxRTO)
            timerStart = now
            resendDue = false
            if inFlightBytes == 0 {
                return peerWindow == 0 ? [sendNext(min(1, pendingBytes), now: now)] : []
            }
            if peerWindow > 0 { recoveryEnd = sndNxt }
            return [firstUnacknowledged()]
        }
        guard resendDue else { return [] }
        resendDue = false
        guard peerWindow > 0, inFlightBytes > 0 else { return [] }
        recoveryEnd = recoveryEnd ?? sndNxt
        timerStart = now
        return [firstUnacknowledged()]
    }

    /// The next `count` unsent bytes, or the FIN when `count` is 0.
    private func sendNext(_ count: Int, now: TimeInterval) -> Segment {
        if inFlightBytes == 0 { timerStart = now }
        let start = acknowledgedPrefix + sentBytes
        let segment = Segment(seq: sndNxt, payload: held.subdata(in: start..<start + count), fin: count == 0)
        if count == 0 { fin = .sent }
        sndNxt &+= UInt32(max(count, 1))
        return segment
    }

    private func firstUnacknowledged() -> Segment {
        let count = min(mss, sentBytes, max(peerWindow, 1))
        let payload = held.subdata(in: acknowledgedPrefix..<acknowledgedPrefix + count)
        return Segment(seq: sndUna, payload: payload, fin: count == 0)
    }

    private func dropAcknowledged(_ advance: Int) {
        let bytes = min(advance, sentBytes)
        if advance > bytes { fin = .acknowledged }
        sndUna &+= UInt32(advance)
        acknowledgedPrefix += bytes
        budget.release(bytes)
        // Compacting only once half is dead copies each byte at most once on average.
        if pendingBytes <= acknowledgedPrefix {
            held = held.subdata(in: acknowledgedPrefix..<held.count)
            acknowledgedPrefix = 0
        }
    }

    private func restartTimer(_ now: TimeInterval) {
        retries = 0
        rto = Self.initialRTO
        timerStart = isDrained ? nil : now
    }
}
