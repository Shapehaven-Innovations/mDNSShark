import Testing
import Foundation
import UIKit
import HTTPExchange
@testable import mDNSShark

/// Requests and responses as the extension records them.
enum ExchangeFixture {
    static func message(_ start: StartLine, _ headers: [(String, String)] = [], body: Data? = Data(), length: Int? = nil,
                        truncated: Bool = false, complete: Bool = true) -> HTTPMessageRecord {
        HTTPMessageRecord(startLine: start, headers: headers.map { HTTPHeaderField(name: $0.0, value: $0.1) }, body: body,
                          bodyLength: length ?? body?.count ?? 0, bodyTruncated: truncated, complete: complete)
    }

    static func request(_ method: String = "GET", _ target: String = "/", _ headers: [(String, String)] = [], body: Data? = Data()) -> HTTPMessageRecord {
        message(.request(method: method, target: target, version: "HTTP/1.1"), headers, body: body)
    }

    static func response(_ status: Int = 200, _ headers: [(String, String)] = [], body: Data? = Data(), length: Int? = nil,
                         truncated: Bool = false, complete: Bool = true) -> HTTPMessageRecord {
        message(.response(status: status, reason: "", version: "HTTP/1.1"), headers, body: body, length: length, truncated: truncated, complete: complete)
    }

    static func record(_ host: String = "api.example.com", request: HTTPMessageRecord? = request(), response: HTTPMessageRecord? = response(),
                       verified: Bool = true, at: Date = Date(), note: ProtocolNote? = nil, close: CloseReason? = nil) -> HTTPExchangeRecord {
        HTTPExchangeRecord(sessionNumber: 12, indexInSession: 2, host: host, destinationIP: "203.0.113.5", destinationPort: 443,
                           upstreamVerified: verified, startedAt: at, request: request, response: response, protocolNote: note, closeReason: close)
    }
}

@MainActor
@Suite("exchanges.log is read once, tailed and cleared with its capture")
struct ExchangeStoreTests {
    private func folder(_ records: [HTTPExchangeRecord], tail: String = "") throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("store-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try append(records, tail: tail, in: folder)
        return folder
    }

    private func append(_ records: [HTTPExchangeRecord], tail: String = "", in folder: URL) throws {
        let url = CaptureFileProtection.exchangesLogURL(in: folder)
        var data = (try? Data(contentsOf: url)) ?? Data()
        for record in records { data += try ExchangeLineCoding.encode(record) }
        try (data + Data(tail.utf8)).write(to: url)
    }

    @Test func loadsWholeFileAndSkipsPartialLine() async throws {
        let body = Data(repeating: 65, count: 300_000)
        let records = [ExchangeFixture.record("one.example"), ExchangeFixture.record("two.example", request: ExchangeFixture.request("POST", "/a", body: body))]
        let folder = try folder(records, tail: "{\"schema"); defer { try? FileManager.default.removeItem(at: folder) }
        let store = ExchangeStore(container: folder)
        await store.readNew()
        #expect(store.rows.map(\.record.host) == ["one.example", "two.example"])
        #expect(store.rows[1].record.request?.body == nil)
        #expect(await store.full(store.rows[1])?.request?.body == body)
    }

    @Test func tailReadsOnlyNewCompleteLines() async throws {
        let folder = try folder([ExchangeFixture.record("one.example")]); defer { try? FileManager.default.removeItem(at: folder) }
        let store = ExchangeStore(container: folder)
        await store.readNew()
        await store.readNew()
        #expect(store.rows.count == 1)
        try append([ExchangeFixture.record("two.example")], in: folder)
        await store.readNew()
        #expect(store.rows.map(\.record.host) == ["one.example", "two.example"])
        #expect(await store.full(store.rows[1])?.host == "two.example")
        #expect(store.reads == 2)
    }

    @Test func clearEmptiesExchangesAndDeletedFilesGiveNoRecord() async throws {
        let folder = try folder([ExchangeFixture.record()]); defer { try? FileManager.default.removeItem(at: folder) }
        let store = ExchangeStore(container: folder)
        await store.readNew()
        let row = try #require(store.rows.first)
        try FileManager.default.removeItem(at: CaptureFileProtection.exchangesLogURL(in: folder))
        #expect(await store.full(row) == nil)
        store.clear()
        await store.readNew()
        #expect(store.rows.isEmpty)
    }

    @Test func recordsOlderThanTheCaptureAreNotShown() async throws {
        let folder = try folder([ExchangeFixture.record(at: Date().addingTimeInterval(-3600))]); defer { try? FileManager.default.removeItem(at: folder) }
        let meta = CaptureFileProtection.provisionalMeta(start: Date(), availableMemory: 0)
        try JSONSerialization.data(withJSONObject: meta).write(to: folder.appendingPathComponent("capture-meta.json"))
        let store = ExchangeStore(container: folder)
        await store.readNew()
        await store.readNew()
        #expect(store.rows.isEmpty)
        #expect(store.reads == 1)
        // The capture extension then starts its own file.
        try FileManager.default.removeItem(at: CaptureFileProtection.exchangesLogURL(in: folder))
        try append([ExchangeFixture.record("new.example"), ExchangeFixture.record("newer.example")], in: folder)
        await store.readNew()
        #expect(store.rows.map(\.record.host) == ["new.example", "newer.example"])
    }

    @Test func aSmallerFileReplacesTheRows() async throws {
        let folder = try folder([ExchangeFixture.record("one.example"), ExchangeFixture.record("two.example")])
        defer { try? FileManager.default.removeItem(at: folder) }
        let store = ExchangeStore(container: folder)
        await store.readNew()
        try FileManager.default.removeItem(at: CaptureFileProtection.exchangesLogURL(in: folder))
        try append([ExchangeFixture.record("new.example")], in: folder)
        await store.readNew()
        #expect(store.rows.map(\.record.host) == ["new.example"])
    }

    @Test func cuttingBackAnUnfinishedLineKeepsTheRows() async throws {
        let folder = try folder([ExchangeFixture.record("one.example")]); defer { try? FileManager.default.removeItem(at: folder) }
        let url = CaptureFileProtection.exchangesLogURL(in: folder)
        let whole = try Data(contentsOf: url)
        let next = try ExchangeLineCoding.encode(ExchangeFixture.record("two.example"))
        try (whole + next.prefix(40)).write(to: url)
        let store = ExchangeStore(container: folder)
        await store.readNew()
        let first = store.rows.map(\.id)
        // Replaced at the same offset by a marker that shows whether the first line was read again.
        try Data(repeating: 32, count: whole.count).write(to: url)
        await store.readNew()
        #expect(first.count == 1 && store.rows.map(\.id) == first)
    }

    @Test func anUnfinishedLineIsReadOnceUntilItGrows() async throws {
        let line = try ExchangeLineCoding.encode(ExchangeFixture.record("one.example"))
        let folder = try folder([]); defer { try? FileManager.default.removeItem(at: folder) }
        let url = CaptureFileProtection.exchangesLogURL(in: folder)
        try line.prefix(40).write(to: url)
        let store = ExchangeStore(container: folder)
        for _ in 0..<3 { await store.readNew() }
        #expect(store.reads == 1 && store.rows.isEmpty)
        try line.write(to: url)
        await store.readNew()
        #expect(store.rows.map(\.record.host) == ["one.example"])
    }

    @Test func writesHARForTheGivenRowsOnly() async throws {
        let body = Data(repeating: 65, count: 200_000)
        let records = (0..<5).map { ExchangeFixture.record("h\($0).example", response: ExchangeFixture.response(body: body)) }
        let folder = try folder(records); defer { try? FileManager.default.removeItem(at: folder) }
        let store = ExchangeStore(container: folder)
        await store.readNew()
        let file = try #require(await store.writeHAR([store.rows[1], store.rows[3]], detail: .full, version: "2.0", kind: "requests", directory: folder))
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: [String: Any]]
        let entries = try #require(root?["log"]?["entries"] as? [[String: Any]])
        #expect(entries.compactMap { ($0["request"] as? [String: Any])?["url"] as? String } == ["https://h1.example/", "https://h3.example/"])
        let rows = store.rows
        try FileManager.default.removeItem(at: CaptureFileProtection.exchangesLogURL(in: folder))
        #expect(await store.writeHAR(rows, detail: .full, version: "2.0", kind: "gone", directory: folder) == nil)
        try append([ExchangeFixture.record("new.example")], in: folder)
        #expect(await store.writeHAR(rows, detail: .full, version: "2.0", kind: "gone", directory: folder) == nil)
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder.path).allSatisfy { !$0.contains("gone") })
        let missing = folder.appendingPathComponent("missing")
        #expect(await store.writeHAR(store.rows, detail: .full, version: "2.0", kind: "requests", directory: missing) == nil)
    }

    @Test func missingFileShowsNothing() async {
        let store = ExchangeStore(container: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))
        await store.readNew()
        #expect(store.rows.isEmpty)
    }
}

@Suite("Exchange rows, bodies, search and actions")
struct ExchangeViewerTests {
    private typealias Fixture = ExchangeFixture

    @Test func rowStatuses() {
        func status(_ record: HTTPExchangeRecord) -> String { ExchangeRowModel(record: record).status }
        #expect(status(Fixture.record(response: Fixture.response(401))) == "401")
        #expect(status(Fixture.record(response: nil)) == "pending")
        #expect(status(Fixture.record(response: nil, close: .upstreamEnded)) == "no response")
        #expect(status(Fixture.record(response: nil, close: .capExceeded)) == "not recorded")
        #expect(status(Fixture.record(request: nil, response: nil, close: .failed("x"))) == "failed")
        #expect(status(Fixture.record(request: nil, response: nil, note: .http2Preface)) == "HTTP/2")
    }

    @Test func rowTexts() {
        let evening = Calendar.current.date(bySettingHour: 18, minute: 12, second: 24, of: Date())!
        #expect(SiteRowModel.time(evening) == "18:12:24")
        let model = ExchangeRowModel(record: Fixture.record(request: Fixture.request("POST", "/v1/login"),
                                                            response: Fixture.response(body: nil, length: 88_000), verified: false))
        #expect(model.address == "api.example.com/v1/login")
        #expect(model.size == BodyPresentation.size(88_000))
        #expect(model.isUnverified)
        #expect(model.accessibilityLabel.contains("status 200") && model.accessibilityLabel.contains("certificate not verified"))
        #expect(!ExchangeRowModel(record: Fixture.record(request: nil, response: nil, verified: false, close: .failed("x"))).isUnverified)
    }

    @Test func bodyShowsTextOrHex() {
        #expect(BodyPresentation.make(message: Fixture.response(body: Data("héllo\n".utf8))).content == .text("héllo\n"))
        let binary = BodyPresentation.make(message: Fixture.response(body: Data([0, 1, 0xFF, 65])))
        #expect(binary.content == .hex("0000  00 01 ff 41              ...A"))
        #expect(BodyPresentation.make(message: Fixture.response()).notes == ["No body."])
    }

    @Test func bodyNotesSayWhatIsMissing() {
        let cut = BodyPresentation.make(message: Fixture.response(body: Data("abcé".utf8.dropLast()), length: 2_300_000, truncated: true))
        #expect(cut.content == .text("abc"))
        #expect(cut.notes == ["First \(BodyPresentation.size(4)) of \(BodyPresentation.size(2_300_000)) recorded."])
        let missing = BodyPresentation.make(message: Fixture.response(body: nil, length: 5000))
        #expect(missing.content == .none)
        #expect(missing.notes == ["Body not recorded (\(BodyPresentation.size(5000)))."])
        #expect(missing.isResponseNotRecorded)
        let broken = Fixture.response(body: Data("ab".utf8), complete: false)
        #expect(BodyPresentation.make(message: broken).notes == ["Connection closed before the body finished."])
        #expect(BodyPresentation.make(message: broken, fellBehind: true).notes == ["Recording stopped: the capture fell behind."])
        let damaged = BodyPresentation.make(message: Fixture.response(200, [("content-encoding", "gzip")], body: Data("plain".utf8)))
        #expect(damaged.content == .text("plain"))
        #expect(damaged.notes == ["Could not be decoded from gzip."])
    }

    @Test func longTextIsSplitWithoutLosingAnything() {
        let lines = (0..<900).map { "line \($0)" }.joined(separator: "\n")
        #expect(BodyPresentation.pieces(of: lines).count > 1)
        #expect(BodyPresentation.pieces(of: lines).joined(separator: "\n") == lines)
        let single = String(repeating: "x", count: 5001)
        #expect(BodyPresentation.pieces(of: single).map(\.count) == [2000, 2000, 1001])
    }

    @Test func storedHexDumpKeepsItsCapLine() {
        #expect(HexDump.format(stored: "41 42\n... 10 more bytes") == "0000  41 42                    AB\n... 10 more bytes")
    }

    private func packet(_ info: String = "", payload: String? = nil) -> PacketModel {
        PacketModel(frameNumber: 1, sourceIP: "10.0.0.2", destinationIP: "192.0.2.77", sourcePort: 51_000, destinationPort: 8080,
                    protocolName: "TCP", length: 40, info: info, hexDump: "de ad be ef", payloadText: payload)
    }

    @Test func packetSearch() {
        func found(_ text: String, _ packet: PacketModel) -> Bool { !PacketSearch.packets([packet], matching: text).isEmpty }
        let plain = packet("Query Router.local", payload: "GET /login")
        for text in ["192.0.2.77", "8080", "tcp", "router", "LOGIN", "port:51000", "port:8080", "host:192.0.2.77", "host:10.0", "tcp login", ""] {
            #expect(found(text, plain), "\(text)")
        }
        for text in ["dead", "de ad", "tcp nothing", "port:9", "port:80", "port:510", "host:192.0.2.7", "status:200"] { #expect(!found(text, plain), "\(text)") }
        let long = packet(payload: String(repeating: "a", count: PacketSearch.payloadLimit) + "needle")
        #expect(!found("needle", long))
    }

    @Test func bypassRules() {
        let defaults = SharedSettings.defaultTLSBypassDomains
        #expect(BypassRule.adding("Pinned.Bank.example", to: defaults) == defaults + ["pinned.bank.example"])
        #expect(BypassRule.covers("a.bank.com", in: ["Bank.com"]) && BypassRule.covers("bank.com", in: ["bank.com"]))
        #expect(!BypassRule.covers("notbank.com", in: ["bank.com"]))
    }

    @Test func bypassHostIsTheBareHost() {
        for text in ["https://bank.com/", "Bank.com", " bank.com. ", "bank.com:443", "*.bank.com", "https://me@bank.com/login?a=b#c", "http://bank.com?x=1"] {
            #expect(SharedSettings.bypassHost(from: text) == "bank.com", "\(text)")
        }
        #expect(SharedSettings.bypassHost(from: "https://www.bank.com/a") == "www.bank.com")
        #expect(SharedSettings.bypassHost(from: "192.168.1.5") == "192.168.1.5")
        for text in ["", "bank", "https://", "a..b", "my bank.com", ".com", "*."] { #expect(SharedSettings.bypassHost(from: text) == nil, "\(text)") }
    }

    @Test func savedBypassEntriesAreCleanedOnce() {
        let key = "tlsBypassList", saved = SharedSettings.suite.object(forKey: key); defer { SharedSettings.suite.set(saved, forKey: key) }
        SharedSettings.tlsBypassList = ["https://bank.com/login", "bank.com", "nas"]
        #expect(SharedSettings.tlsBypassList == ["bank.com", "nas"] && SharedSettings.tlsBypassList == ["bank.com", "nas"])
        SharedSettings.tlsBypassList = []
        #expect(SharedSettings.tlsBypassList.isEmpty)
    }

    @Test func dnsServerCheck() {
        #expect(SharedSettings.isUsableDNSServer(" 1.1.1.1 "))
        for text in ["", "abc", "1.1.1", "300.1.1.1", "2606:4700::1111"] { #expect(!SharedSettings.isUsableDNSServer(text), "\(text)") }
    }

    @Test func clipboardStaysLocalAndExpires() {
        let now = Date()
        let options = ExchangeActions.clipboardOptions(now: now)
        #expect(options[.localOnly] as? Bool == true)
        #expect(options[.expirationDate] as? Date == now.addingTimeInterval(60))
    }

    @Test func fileNamesKeepOnlySafeCharacters() {
        #expect(ExchangeActions.fileName("../é/api.example.com:443") == "..api.example.com443")
    }
}
