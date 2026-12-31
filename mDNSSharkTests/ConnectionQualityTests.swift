import Foundation
import Network
import Testing
@testable import mDNSShark

private func event(_ kind: ConnectionEvent.Kind, _ address: String = "203.0.113.10", port: UInt16 = 443, from devicePort: UInt16 = 50_000,
                   at seconds: Double = 0, name: String? = nil, roundTrip: Int? = nil, sent: Int64? = nil, retransmitted: Int64? = nil) -> ConnectionEvent {
    ConnectionEvent(kind: kind, address: address, port: port, devicePort: devicePort, startedAt: Date(timeIntervalSince1970: 1_800_000_000 + seconds),
                    name: name, roundTrip: roundTrip, sent: sent, retransmitted: retransmitted)
}

@Suite("ConnectionStats adds up what iOS measured")
struct ConnectionStatsTests {
    @Test func countsAndMedian() {
        var stats = ConnectionStats()
        #expect(stats.isEmpty && stats.medianRoundTrip == nil)
        stats.add([event(.opened, roundTrip: 10), event(.opened, roundTrip: 40), event(.opened)])
        #expect(stats.medianRoundTrip == 0.025)
        stats.add([event(.opened, roundTrip: 40), event(.finished, sent: 1_000, retransmitted: 100), event(.finished, sent: 500, retransmitted: 0)])
        #expect(stats.medianRoundTrip == 0.040)
        #expect(stats.opened == 4 && stats.bytesSent == 1_500 && stats.bytesRetransmitted == 100)
    }

    @Test func failuresAreGroupedByTargetAndKind() {
        var stats = ConnectionStats()
        stats.add([event(.refused, port: 8080), event(.noAnswer, name: "a.example"), event(.noAnswer, name: "a.example"), event(.reset, name: "a.example")])
        #expect(stats.refused == 1 && stats.noAnswer == 2 && stats.reset == 1)
        #expect(stats.failures.first == .init(target: "a.example:443", kind: .noAnswer, count: 2))
        #expect(stats.failures.contains(.init(target: "203.0.113.10:8080", kind: .refused, count: 1)))
    }

    @Test func ownScanIsLeftOut() {
        let probe = ScanTrafficLedger.Probe(ip: "192.168.1.5", port: 22, at: event(.refused).startedAt, localPort: 50_000)
        var stats = ConnectionStats()
        stats.add([event(.refused, "192.168.1.5", port: 22), event(.refused, "192.168.1.5", port: 22, from: 50_001)], ownScan: ScanTrafficFilter(probes: [probe]))
        #expect(stats.refused == 1)
    }
}

@Suite("The connection totals survive a relaunch")
@MainActor struct SavedConnectionStatsTests {
    @Test func theOwnScanStaysOutAfterARelaunch() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        func meta(_ start: String) throws {
            try JSONSerialization.data(withJSONObject: ["captureStart": start]).write(to: folder.appendingPathComponent("capture-meta.json"))
        }
        try meta("2027-01-15T08:00:00Z")
        let log = ConnectionLog(ConnectionEvent.fileURL(in: folder))
        log.append(event(.refused))
        let offset = UInt64(try Data(contentsOf: ConnectionEvent.fileURL(in: folder)).count)
        log.append(event(.opened, from: 50_001))
        log.close()
        // The refused connection was the app's own, so the saved totals are empty.
        SavedConnectionStats.save(ConnectionStats(), offset: offset, in: folder)

        let manager = PacketCaptureManager(container: folder)
        await manager.restoreLastCapture { .stopped }
        #expect(manager.connections.opened == 1 && manager.connections.refused == 0)

        try meta("2027-01-15T09:00:00Z")
        #expect(SavedConnectionStats.load(in: folder) == nil)
        manager.deleteCapture()
        #expect(manager.connections.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: SavedConnectionStats.fileURL(in: folder).path))
    }
}

@Suite("ConnectionLog writes each failure once")
struct ConnectionLogTests {
    @Test func linesAreReadBack() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: url) }
        let log = ConnectionLog(url)
        let events = [event(.opened, roundTrip: 38), event(.finished, sent: 9, retransmitted: 1)]
        events.forEach(log.append)
        log.close()
        let lines = try Data(contentsOf: url).split(separator: 10)
        #expect(try lines.map { try JSONDecoder().decode(ConnectionEvent.self, from: $0) } == events)
    }

    @Test func aRepeatedFailureCountsOnce() {
        let log = ConnectionLog(FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))
        #expect(log.isNew(event(.noAnswer)))
        #expect(!log.isNew(event(.noAnswer, at: 4)))
        #expect(log.isNew(event(.noAnswer, from: 50_001, at: 4)))
        #expect(log.isNew(event(.noAnswer, at: 200)))
        #expect(log.isNew(event(.opened)) && log.isNew(event(.opened)))
    }
}

@Suite("ConnectionWatch reports a real connection", .serialized)
struct ConnectionWatchTests {
    @Test func errorsThatSayNothingAboutTheServerAreIgnored() {
        func kind(_ code: POSIXErrorCode, isOpen: Bool = false, _ reason: NWPath.UnsatisfiedReason? = nil) -> ConnectionEvent.Kind? {
            ConnectionWatch.failure(.posix(code), unsatisfiedReason: reason, isOpen: isOpen)
        }
        #expect(kind(.ECONNREFUSED) == .refused)
        #expect(kind(.ECONNRESET, isOpen: true) == .reset)
        #expect(kind(.ETIMEDOUT) == .noAnswer && kind(.EHOSTUNREACH) == .noAnswer)
        #expect(kind(.ETIMEDOUT, isOpen: true) == nil)
        #expect(kind(.ENETDOWN) == nil && kind(.ENETUNREACH) == nil && kind(.ECANCELED, isOpen: true) == nil)
        #expect(kind(.ECONNREFUSED, .localNetworkDenied) == nil)
    }

    private final class Box: @unchecked Sendable { var events: [ConnectionEvent] = [] }

    /// Connects over loopback, sends, cancels and returns what was reported.
    private func run(port: NWEndpoint.Port, bytes: Int) async -> [ConnectionEvent] {
        let box = Box(), reports = ConnectionReports { box.events.append($0) }
        let connection = NWConnection(host: "127.0.0.1", port: port, using: .tcp)
        let watch = reports.watch(connection, address: "127.0.0.1", port: port.rawValue, devicePort: 1)
        connection.stateUpdateHandler = { [weak connection] state in
            watch.update(state, of: connection)
            switch state {
            case .ready: connection?.send(content: Data(count: bytes), completion: .contentProcessed { _ in connection?.cancel() })
            case .waiting: connection?.cancel()
            default: break
            }
        }
        connection.start(queue: DispatchQueue(label: "test"))
        await Task.detached { reports.wait(upTo: 10) }.value
        return box.events
    }

    @Test func openedAndFinished() async throws {
        let listener = try NWListener(using: .tcp)
        listener.newConnectionHandler = { $0.start(queue: .global()); $0.receive(minimumIncompleteLength: 1, maximumLength: 100_000) { _, _, _, _ in } }
        await withCheckedContinuation { (done: CheckedContinuation<Void, Never>) in
            listener.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            listener.start(queue: .global())
        }
        defer { listener.cancel() }
        let events = await run(port: try #require(listener.port), bytes: 5_000)
        #expect(events.map(\.kind) == [.opened, .finished])
        #expect(events.first?.roundTrip != nil)
        #expect(events.last?.sent == 5_000 && events.last?.retransmitted == 0)
    }

    @Test func refused() async {
        #expect(await run(port: 9, bytes: 1).map(\.kind) == [.refused])
    }
}
