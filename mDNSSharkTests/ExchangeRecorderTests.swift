import Testing
import Foundation
import HTTPExchange
@testable import mDNSShark

@Suite("Exchanges are written to exchanges.log without ever failing the tunnel")
struct ExchangeRecorderTests {
    private final class Box { var value = 64 << 20 }

    private let url = FileManager.default.temporaryDirectory.appendingPathComponent("exchanges-\(UUID().uuidString).log")
    private let meta = TLSSessionMeta(sni: "api.example.com", dstIP: "192.0.2.1", dstPort: 443,
                                      openedAt: Date(timeIntervalSince1970: 1_800_000_000), upstreamVerified: true)

    private func limits(inFlight: Int = 4 << 20) -> ExchangeLimits {
        ExchangeLimits(maxHead: 65_536, maxRequestBody: 262_144, maxResponseBody: 131_072, inFlightBudget: inFlight)
    }

    private func recorder(inFlight: Int = 4 << 20, memory: Box = Box(), fileCap: Int = 64 << 20, failureCap: Int = 500,
                          append: @escaping (FileHandle, Data) throws -> Void = { try $0.write(contentsOf: $1) }) throws -> ExchangeRecorder {
        let recorder = ExchangeRecorder(fileURL: url, limits: limits(inFlight: inFlight), availableMemory: { memory.value },
                                        fileCap: fileCap, failureCap: failureCap, append: append)
        try recorder.open()
        return recorder
    }

    private func written() throws -> [HTTPExchangeRecord] {
        let data = try Data(contentsOf: url)
        let result = ExchangeLineCoding.decode(data)
        #expect(result.consumed == data.count)
        return result.records
    }

    private func get(_ target: String) -> Data { Data("GET \(target) HTTP/1.1\r\nHost: api.example.com\r\n\r\n".utf8) }
    private func ok(_ body: String) -> Data { Data("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)".utf8) }
    /// A POST whose body never finishes, so its bytes stay in memory.
    private func openPost(_ bytes: Int) -> Data {
        Data("POST /up HTTP/1.1\r\nContent-Length: 1000000\r\n\r\n".utf8) + Data(repeating: 65, count: bytes)
    }

    @Test func pairsSessionsSeparately() throws {
        let recorder = try recorder(); defer { try? FileManager.default.removeItem(at: url) }
        recorder.record(session: 1, direction: .request, data: get("/one"), meta: meta)
        recorder.record(session: 2, direction: .request, data: get("/two"), meta: meta)
        recorder.record(session: 2, direction: .response, data: ok("2"), meta: meta)
        recorder.record(session: 1, direction: .response, data: ok("1"), meta: meta)
        let records = try written()
        #expect(records.map(\.sessionNumber) == [2, 1])
        #expect(records.map { $0.request?.target } == ["/two", "/one"])
        #expect(records.map { $0.response?.body } == [Data("2".utf8), Data("1".utf8)])
        #expect(recorder.exchangesWritten == 2)
        #expect(recorder.bufferedBytes == 0)
    }

    @Test func openStartsWithAnEmptyFile() throws {
        try Data("old\n".utf8).write(to: url); defer { try? FileManager.default.removeItem(at: url) }
        _ = try recorder()
        #expect(try Data(contentsOf: url).isEmpty)
    }

    @Test func closeFlushesTheUnfinishedExchangeOnce() throws {
        let recorder = try recorder(); defer { try? FileManager.default.removeItem(at: url) }
        recorder.record(session: 1, direction: .request, data: get("/"), meta: meta)
        recorder.sessionClosed(1, meta: meta, reason: .deviceClosed)
        recorder.sessionClosed(1, meta: meta, reason: .deviceClosed)
        recorder.record(session: 1, direction: .response, data: ok("late"), meta: meta)
        recorder.finishAll(reason: .tunnelStopped)
        let records = try written()
        #expect(records.map(\.closeReason) == [.deviceClosed])
        #expect(recorder.bufferedBytes == 0)
    }

    @Test func finishAllThenLateEventsChangeNothing() throws {
        let recorder = try recorder(); defer { try? FileManager.default.removeItem(at: url) }
        for session in 1...3 { recorder.record(session: UInt64(session), direction: .request, data: get("/\(session)"), meta: meta) }
        recorder.finishAll(reason: .tunnelStopped)
        recorder.close()
        recorder.sessionClosed(2, meta: meta, reason: .failed("late"))
        recorder.sessionClosed(9, meta: meta, reason: .failed("late"))
        recorder.record(session: 10, direction: .request, data: get("/late"), meta: meta)
        recorder.recordGap(session: 11, direction: .request, bytes: 5, meta: meta)
        let records = try written()
        #expect(records.map { $0.request?.target } == ["/1", "/2", "/3"])
        #expect(records.allSatisfy { $0.closeReason == .tunnelStopped })
        #expect(recorder.exchangesWritten == 3)
        #expect(recorder.bufferedBytes == 0)
    }

    @Test func onlyFailuresOfUnseenSessionsAreRecordedUpToTheCap() throws {
        let recorder = try recorder(failureCap: 2); defer { try? FileManager.default.removeItem(at: url) }
        recorder.sessionClosed(1, meta: meta, reason: nil)
        recorder.sessionClosed(2, meta: meta, reason: .deviceClosed)
        recorder.sessionClosed(3, meta: nil, reason: .failed("no host"))
        for session in 4...8 { recorder.sessionClosed(UInt64(session), meta: meta, reason: .failed("handshake")) }
        let records = try written()
        #expect(records.map(\.sessionNumber) == [4, 5])
        #expect(records.first?.closeReason == .failed("handshake"))
        #expect(records.first?.request == nil)
        #expect(records.first?.host == "api.example.com")
        #expect(records.first?.startedAt == meta.openedAt)
    }

    @Test func gapStopsTheConnectionAndIsCounted() throws {
        let recorder = try recorder(); defer { try? FileManager.default.removeItem(at: url) }
        recorder.record(session: 1, direction: .request, data: get("/"), meta: meta)
        recorder.recordGap(session: 1, direction: .response, bytes: 100, meta: meta)
        recorder.recordGap(session: 1, direction: .response, bytes: 100, meta: meta)
        recorder.record(session: 1, direction: .response, data: ok("x"), meta: meta)
        recorder.sessionClosed(1, meta: meta, reason: .failed("later"))
        let records = try written()
        #expect(records.map(\.closeReason) == [.capExceeded])
        #expect(records.first?.request?.target == "/")
        #expect(recorder.droppedChunks == 2)
        #expect(recorder.bufferedBytes == 0)
    }

    @Test func inFlightBudgetCoversAllSessionsTogether() throws {
        let recorder = try recorder(inFlight: 100_000); defer { try? FileManager.default.removeItem(at: url) }
        // No session reaches the budget alone; heads only starts at half, so both bodies start under it.
        recorder.record(session: 1, direction: .request, data: openPost(40_000), meta: meta)
        recorder.record(session: 2, direction: .request, data: openPost(30_000), meta: meta)
        #expect(try written().isEmpty)
        recorder.record(session: 2, direction: .request, data: Data(repeating: 66, count: 35_000), meta: meta)
        let records = try written()
        #expect(records.map(\.sessionNumber) == [2])
        #expect(records.first?.closeReason == .capExceeded)
        #expect(records.first?.request?.body?.count == 65_000)
        #expect(recorder.bufferedBytes > 40_000 && recorder.bufferedBytes < 50_000)
        // Session 1 is still recorded, and new sessions are too.
        recorder.record(session: 3, direction: .request, data: get("/new"), meta: meta)
        recorder.record(session: 3, direction: .response, data: ok("n"), meta: meta)
        #expect(try written().last?.request?.target == "/new")
        recorder.sessionClosed(1, meta: meta, reason: .deviceClosed)
        #expect(recorder.bufferedBytes == 0)
    }

    @Test func bodiesStopWhileTheTotalIsOverHalf() throws {
        let recorder = try recorder(inFlight: 100_000); defer { try? FileManager.default.removeItem(at: url) }
        recorder.record(session: 1, direction: .request, data: openPost(60_000), meta: meta)
        recorder.record(session: 2, direction: .request, data: get("/"), meta: meta)
        recorder.record(session: 2, direction: .response, data: ok("body"), meta: meta)
        let response = try #require(try written().first?.response)
        #expect(response.body == nil)
        #expect(response.bodyLength == 4)
    }

    @Test func lowMemoryTurnsBodiesOffUntilItRecovers() throws {
        let memory = Box()
        let recorder = try recorder(memory: memory); defer { try? FileManager.default.removeItem(at: url) }
        for available in [64, 5, 8, 5, 11] {
            memory.value = available << 20
            recorder.record(session: 1, direction: .request, data: get("/\(available)"), meta: meta)
            recorder.record(session: 1, direction: .response, data: ok("b"), meta: meta)
        }
        #expect(try written().map { $0.response?.body != nil } == [true, false, false, false, true])
        #expect(recorder.lowMemoryEvents == 1)
    }

    @Test func noMemoryFigureDisablesTheGuard() throws {
        let memory = Box(); memory.value = 0
        let recorder = try recorder(memory: memory); defer { try? FileManager.default.removeItem(at: url) }
        recorder.record(session: 1, direction: .request, data: get("/"), meta: meta)
        recorder.record(session: 1, direction: .response, data: ok("b"), meta: meta)
        #expect(try written().first?.response?.body == Data("b".utf8))
        #expect(recorder.lowMemoryEvents == 0)
    }

    @Test func fullFileKeepsHeadsOnly() throws {
        let recorder = try recorder(fileCap: 100); defer { try? FileManager.default.removeItem(at: url) }
        for _ in 0..<2 {
            recorder.record(session: 1, direction: .request, data: get("/"), meta: meta)
            recorder.record(session: 1, direction: .response, data: ok("b"), meta: meta)
        }
        #expect(try written().map { $0.response?.body } == [Data("b".utf8), nil])
    }

    @Test func aFailedWriteLosesOnlyItsOwnRecord() throws {
        var attempt = 0
        let recorder = try recorder(append: { handle, line in
            attempt += 1
            guard attempt == 2 else { return try handle.write(contentsOf: line) }
            try handle.write(contentsOf: line.prefix(line.count / 2))
            throw CocoaError(.fileWriteOutOfSpace)
        })
        defer { try? FileManager.default.removeItem(at: url) }
        for target in ["/1", "/2", "/3"] {
            recorder.record(session: 1, direction: .request, data: get(target), meta: meta)
            recorder.record(session: 1, direction: .response, data: ok("b"), meta: meta)
        }
        #expect(try written().map { $0.request?.target } == ["/1", "/3"])
        #expect(recorder.exchangesWritten == 2)
        #expect(recorder.writeFailures == 1)
    }

    @Test func openFailsWithoutAFolder() {
        let missing = ExchangeRecorder(fileURL: url.appendingPathComponent("missing"), limits: limits(), availableMemory: { 0 })
        #expect(throws: (any Error).self) { try missing.open() }
    }

    @Test func undecidedVerificationIsRecordedAsNotVerified() {
        var undecided = meta
        undecided.upstreamVerified = nil
        #expect(!undecided.recorded.upstreamVerified)
        #expect(meta.recorded.upstreamVerified)
    }
}
