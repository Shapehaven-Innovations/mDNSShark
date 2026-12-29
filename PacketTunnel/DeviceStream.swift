// PacketTunnel/DeviceStream.swift
import Foundation

/// The device-facing side of one intercepted connection: sequence numbers, the bytes waiting in both directions, and
/// teardown. It outlives the TLS session, so held bytes still arrive and the device's own FIN is answered.
/// Thread-safe. `send` runs under the lock, which keeps packets in sequence order, so it must not call back.
final class DeviceStream {
    /// A TCP segment from the device.
    struct Segment {
        let seq: UInt32
        let ack: UInt32
        let window: UInt16
        let flags: UInt8
        var payload = Data()

        var isFIN: Bool { flags & 0x01 != 0 }
        var isSYN: Bool { flags & 0x02 != 0 }
        var isRST: Bool { flags & 0x04 != 0 }
        var isACK: Bool { flags & 0x10 != 0 }
    }

    /// A TCP segment to the device.
    struct Packet: Equatable {
        let seq: UInt32
        let ack: UInt32
        let flags: UInt8
        let window: UInt16
        var payload = Data()
    }

    enum Outcome {
        case handled
        /// The device sends nothing more. Its last bytes may still wait for `takeInbound`, so the caller closes the session after those.
        case deviceFinished
        /// The device dropped an open connection; the caller closes the session.
        case deviceClosed
        /// A SYN for another connection on the same ports; this stream is over.
        case replaced
    }

    /// `closing` has a FIN queued behind the held bytes. `ended` sends nothing more.
    private enum State { case open, closing, ended }

    private static let initialSeq: UInt32 = 100_000

    /// Called once, outside the lock, when the device stopped answering and got a RST.
    var onLost: (() -> Void)?

    private let lock = NSCondition()
    private let clientISN: UInt32
    private let queue: DispatchQueue
    private let clock: () -> TimeInterval
    private let send: ([Packet]) -> Void

    private var state = State.open
    private var clientSeq: UInt32
    private var window: TCPSendWindow?
    private var upstream = UpstreamSendGate()
    private var teardownAcks = TeardownAckGate()
    private var inbound = Data()
    private var deviceFinished = false
    private var roomHandler: (() -> Void)?
    private var lost = false
    private var timer: DispatchSourceTimer?
    private var deadline = LazyDeadline()
    private var lastActivity: TimeInterval

    init(clientISN: UInt32, synWindow: UInt16, mss: Int, budget: SendBudget, queue: DispatchQueue,
         clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
         send: @escaping ([Packet]) -> Void) {
        self.clientISN = clientISN
        self.queue = queue
        self.clock = clock
        self.send = send
        clientSeq = clientISN &+ 1
        window = TCPSendWindow(initialSeq: Self.initialSeq &+ 1,   // SYN consumes one sequence number
                               peerWindow: synWindow, mss: mss, budget: budget)
        lastActivity = clock()
    }

    deinit { timer?.cancel() }

    // MARK: - From the device

    /// Answers the device's SYN, with the same number each time: a different one on a retry is a protocol violation.
    func sendSYNACK() {
        locked { if state != .ended { writeSYNACK() } }
    }

    func receive(_ segment: Segment) -> Outcome {
        locked {
            if segment.isRST {
                if state == .open, deviceFinished {
                    // An app that closes with a reply unread resets after its FIN. It takes nothing more, but what it sent still counts.
                    window = nil
                    lock.broadcast()
                    return .handled
                }
                defer { end() }
                return state == .open ? .deviceClosed : .handled
            }
            if segment.isSYN {
                guard segment.seq == clientISN else {
                    end()
                    return .replaced
                }
                // The device never saw our SYN-ACK.
                if state != .ended { writeSYNACK() }
                return .handled
            }
            if segment.isACK { takeAck(segment) }
            switch state {
            case .open: return receiveOpen(segment)
            case .closing: receiveClosing(segment)
            case .ended: break
            }
            return .handled
        }
    }

    /// The bytes received so far, left in place, once there are `count` of them or the wait ended.
    func peekInbound(atLeast count: Int, timeout: TimeInterval) -> Data {
        locked {
            waitForInbound(count, timeout: timeout)
            return inbound
        }
    }

    /// Takes the bytes received so far. Nil when none came in time or the connection is over.
    /// Call `finishedInbound` once they are passed on: until then they count against the window the device sees.
    func takeInbound(timeout: TimeInterval) -> Data? {
        locked {
            waitForInbound(1, timeout: timeout)
            guard state == .open, !inbound.isEmpty else { return nil }
            defer { inbound = Data() }
            return inbound
        }
    }

    /// True once the device's FIN came and every byte before it was taken.
    var isInboundFinished: Bool { locked { deviceFinished && inbound.isEmpty } }

    func finishedInbound(_ count: Int) {
        locked {
            if state == .open, upstream.finished(count) { write(flags: 0x10) }
        }
    }

    // MARK: - To the device

    /// Blocks until the device has taken enough of what it was sent. The caller stops reading meanwhile, which is what slows the server down.
    func write(_ data: Data) {
        locked {
            while state == .open, window?.canAccept == false { lock.wait() }
            enqueue(data)
        }
    }

    /// For a caller that must not block: `next` runs once there is room for more, and never if the connection ends first.
    func write(_ data: Data, whenRoom next: @escaping () -> Void) {
        locked {
            enqueue(data)
            roomHandler = next
        }
    }

    /// Ends the connection with a FIN after the last held byte. Bytes the device sent that nobody took are dropped.
    func close() {
        locked {
            guard state == .open else { return }
            state = .closing
            inbound = Data()
            roomHandler = nil
            // What the device still sends is dropped, so nothing may keep its window shut.
            upstream = UpstreamSendGate()
            window?.enqueueFIN()
            pump()
            lock.broadcast()
        }
    }

    /// Stops at once, sending nothing.
    func abort() { locked { end() } }

    /// True when nothing waits for the device and nothing was written or acknowledged for `seconds`.
    func isIdle(for seconds: TimeInterval) -> Bool {
        locked { window?.isDrained ?? true && clock() - lastActivity >= seconds }
    }

    /// True when a finished connection has been quiet long enough to forget. An unanswered one ends by itself first.
    func isForgettable(after seconds: TimeInterval) -> Bool {
        locked { state != .open } && isIdle(for: seconds)
    }

    // MARK: - Under the lock

    /// Runs `body` under the lock, then the callbacks it made due without the lock.
    private func locked<T>(_ body: () -> T) -> T {
        lock.lock()
        let result = body()
        var callback: (() -> Void)?
        if lost {
            lost = false
            callback = onLost
        } else if state == .open, window?.canAccept == true {
            callback = roomHandler
            roomHandler = nil
        }
        lock.unlock()
        callback?()
        return result
    }

    private func waitForInbound(_ count: Int, timeout: TimeInterval) {
        let limit = Date().addingTimeInterval(timeout)
        while state == .open, !deviceFinished, inbound.count < count, lock.wait(until: limit) {}
    }

    private func takeAck(_ segment: Segment) {
        let result = window?.acknowledge(ack: segment.ack, window: segment.window,
                                         isPure: segment.payload.isEmpty && !segment.isFIN, now: clock())
        if case .advanced = result { lastActivity = clock() }
        pump()
        if window?.canAccept == true { lock.broadcast() }
    }

    private func receiveOpen(_ segment: Segment) -> Outcome {
        let count = segment.payload.count
        if count > 0 {
            // Anything but the next byte is a retransmit or follows a gap, and bytes beyond the limit are refused.
            // Neither is taken; the ACK tells the device where to continue.
            if segment.seq == clientSeq, !deviceFinished, upstream.accepts(count) {
                clientSeq &+= UInt32(count)
                upstream.began(count)
                inbound.append(segment.payload)
                lock.broadcast()
            }
            write(flags: 0x10)
        }
        guard segment.isFIN else { return .handled }
        // A FIN after a gap waits: acknowledging it would drop the missing bytes for good.
        guard segment.seq &+ UInt32(count) == clientSeq, !deviceFinished else {
            if count == 0 { write(flags: 0x10) }
            return .handled
        }
        clientSeq &+= 1
        deviceFinished = true
        write(flags: 0x10)
        lock.broadcast()
        return .deviceFinished
    }

    /// The device's last data and its FIN are acknowledged so it stops resending them, but nobody reads them.
    private func receiveClosing(_ segment: Segment) {
        lastActivity = clock()
        let consumed = UInt32(segment.payload.count) &+ (segment.isFIN ? 1 : 0)
        if segment.isACK, consumed == 0, segment.seq == clientSeq { return }
        if segment.seq == clientSeq { clientSeq &+= consumed }
        guard teardownAcks.shouldAck(seq: segment.seq, consumed: consumed, now: clock()) else { return }
        write(flags: 0x10)
    }

    private func enqueue(_ data: Data) {
        guard state == .open else { return }
        window?.enqueue(data)
        lastActivity = clock()
        pump()
    }

    /// Sends whatever the window allows or the timeout demands, then sets the timer. Runs after every change to `window`.
    private func pump() {
        guard let window else { return }
        let now = clock()
        let segments = window.retransmissions(now: now) + window.segmentsToSend(now: now)
        if !segments.isEmpty {
            let advertised = upstream.advertise()
            send(segments.map {
                Packet(seq: $0.seq, ack: clientSeq, flags: $0.fin ? 0x11 : 0x18, window: advertised, payload: $0.payload)
            })
        }
        if window.mustReset {
            write(flags: 0x04)
            end()
            lost = true
        } else if let due = window.nextDeadline {
            setTimer(due, now: now)
        }
    }

    private func setTimer(_ due: TimeInterval, now: TimeInterval) {
        guard deadline.needsTimer(at: due) else { return }
        let timer = self.timer ?? makeTimer()
        timer.schedule(deadline: .now() + max(due - now, 0.001), leeway: .milliseconds(20))
    }

    private func makeTimer() -> DispatchSourceTimer {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.setEventHandler { [weak self] in self?.timerFired() }
        timer.resume()
        self.timer = timer
        return timer
    }

    /// Not private so tests can move time without waiting for it.
    func timerFired() {
        locked {
            deadline.fired()
            pump()
        }
    }

    private func write(flags: UInt8) {
        guard let window else { return }
        send([Packet(seq: window.controlSequence, ack: clientSeq, flags: flags, window: upstream.advertise())])
    }

    private func writeSYNACK() {
        send([Packet(seq: Self.initialSeq, ack: clientISN &+ 1, flags: 0x12, window: upstream.advertise())])
    }

    private func end() {
        state = .ended
        window = nil
        inbound = Data()
        roomHandler = nil
        timer?.cancel()
        timer = nil
        lock.broadcast()
    }
}
