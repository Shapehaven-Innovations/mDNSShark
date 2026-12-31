// PacketTunnel/ConnectionWatch.swift
// Shared into the mDNSShark target (pbxproj exception set) so ConnectionWatchTests can reach it.
import Foundation
import Network
import os

/// Makes the watches of one capture and knows when all of them have reported.
final class ConnectionReports: Sendable {
    fileprivate let queue = DispatchQueue(label: "com.mDNSShark.connection-reports", qos: .utility)
    fileprivate let emit: @Sendable (ConnectionEvent) -> Void
    private let open = OSAllocatedUnfairLock(initialState: 0)

    /// `emit` runs on a queue of its own.
    init(emit: @escaping @Sendable (ConnectionEvent) -> Void) { self.emit = emit }

    /// Call right before the connection starts. Its state handler must pass on every state.
    func watch(_ connection: NWConnection, address: String, port: UInt16, devicePort: UInt16) -> ConnectionWatch {
        open.withLock { $0 += 1 }
        return ConnectionWatch(connection, reports: self, address: address, port: port, devicePort: devicePort)
    }

    fileprivate func closed() { open.withLock { $0 -= 1 } }

    /// Waits until every cancelled connection has reported, but no longer than `seconds`.
    func wait(upTo seconds: TimeInterval) {
        let end = Date().addingTimeInterval(seconds)
        while open.withLock({ $0 }) > 0, Date() < end { usleep(10_000) }
    }
}

/// Follows one TCP connection to a server. The packets show the relay's own numbers, so these come from iOS.
final class ConnectionWatch: @unchecked Sendable {
    /// A connection that ends sooner without an answer was given up too early to say anything about the server.
    static let answerWait: TimeInterval = 3

    private let reports: ConnectionReports
    private let transfer: NWConnection.PendingDataTransferReport
    private let base: ConnectionEvent
    // On `reports.queue` only.
    private var isReady = false, isOpenedSent = false, hasFailed = false, hasReported = false, isDone = false

    fileprivate init(_ connection: NWConnection, reports: ConnectionReports, address: String, port: UInt16, devicePort: UInt16) {
        self.reports = reports
        transfer = connection.startDataTransferReport()
        base = ConnectionEvent(kind: .opened, address: address, port: port, devicePort: devicePort, startedAt: Date())
    }

    /// The state handler must hold the watch itself, because the last state can come after the session is gone.
    func update(_ state: NWConnection.State, of connection: NWConnection?) {
        switch state {
        case .ready: ready(connection)
        case .waiting(let error), .failed(let error): failed(error, unsatisfiedReason: connection?.currentPath?.unsatisfiedReason)
        case .cancelled: cancelled(at: Date())
        default: break
        }
    }

    /// Only the first failure of the server counts. One of the phone itself, such as lost Wi-Fi, can come before it.
    func failed(_ error: NWError, unsatisfiedReason: NWPath.UnsatisfiedReason? = nil) {
        reports.queue.async { [self] in
            hasFailed = true
            guard !hasReported, !isDone,
                  let kind = Self.failure(error, unsatisfiedReason: unsatisfiedReason, isOpen: isReady) else { return }
            hasReported = true
            send(kind)
        }
    }

    /// Nil for an error that says nothing about the server, such as no Wi-Fi.
    static func failure(_ error: NWError, unsatisfiedReason: NWPath.UnsatisfiedReason?, isOpen: Bool) -> ConnectionEvent.Kind? {
        guard unsatisfiedReason != .localNetworkDenied, case .posix(let code) = error else { return nil }
        switch code {
        case .ECONNRESET: return .reset
        case .ECONNREFUSED: return isOpen ? nil : .refused
        case .ETIMEDOUT, .EHOSTUNREACH, .EHOSTDOWN: return isOpen ? nil : .noAnswer
        default: return nil
        }
    }

    private func ready(_ connection: NWConnection?) {
        reports.queue.async { [self] in isReady = true }
        connection?.requestEstablishmentReport(queue: reports.queue) { [self] report in
            // A proxy in the path would be measured instead of the server.
            let handshake = report?.usedProxy == true ? nil : report?.handshakes.first { $0.definition == NWProtocolTCP.definition }
            opened(roundTrip: handshake.map { Int(($0.handshakeRTT * 1000).rounded()) })
        }
    }

    private func opened(roundTrip: Int?) {
        guard !isOpenedSent else { return }
        isOpenedSent = true
        send(.opened) { $0.roundTrip = roundTrip }
    }

    private func cancelled(at end: Date) {
        transfer.collect(queue: reports.queue) { [self] report in
            guard !isDone else { return }
            isDone = true
            let path = report.aggregatePathReport
            if isReady {
                opened(roundTrip: nil)
                send(.finished) {
                    $0.sent = Int64(clamping: path.sentTransportByteCount)
                    $0.retransmitted = Int64(clamping: path.retransmittedTransportByteCount)
                }
            } else if !hasFailed, path.sentTransportByteCount == 0, end.timeIntervalSince(base.startedAt) >= Self.answerWait {
                // Bytes sent would mean that TCP opened and only TLS did not.
                send(.noAnswer)
            }
            reports.closed()
        }
    }

    private func send(_ kind: ConnectionEvent.Kind, _ fill: (inout ConnectionEvent) -> Void = { _ in }) {
        var event = base
        event.kind = kind
        fill(&event)
        reports.emit(event)
    }
}
