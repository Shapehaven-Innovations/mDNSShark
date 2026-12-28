import Testing
import Foundation
@testable import mDNSShark

@MainActor
@Suite("Change history file")
struct LANChangeStoreTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let device = UUID()

    private func makeURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("lan-changes-\(UUID().uuidString)/changes.json")
    }

    private func entry(_ minute: Int, events: Int = 0, record: UUID? = nil) -> LANScanEntry {
        let id = record ?? device
        let start = t0.addingTimeInterval(Double(minute) * 60)
        return LANScanEntry(startedAt: start, updatedAt: start, network: LANNetwork(subnet: "192.168.1.0/24"), wifi: nil, bound: [id], seen: [id],
                            snapshots: [id: LANProbeSnapshot(open: [22], probedPorts: [22, 80], certificates: [443: "aa"], tcpAnswered: true)],
                            events: (0..<events).map { LANChangeEvent(kind: .portsChanged, recordID: id, name: "\(minute)-\($0)", opened: [22], closed: []) })
    }

    private func write(_ text: String, to url: URL) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(text.utf8).write(to: url)
    }

    @Test func aScanIsStoredOnceAndReadBack() throws {
        let url = makeURL()
        let store = LANChangeStore(fileURL: url)
        try store.upsert(entry(0, events: 1), keeping: [device])
        var amended = entry(0, events: 2)
        amended.wifi = WiFiNetwork(ssid: "Example", bssid: nil)
        try store.upsert(amended, keeping: [device])
        #expect(store.entries == [amended])
        let again = LANChangeStore(fileURL: url)
        again.load()
        #expect(again.entries == [amended])
    }

    @Test func theFileIsBounded() throws {
        let store = LANChangeStore(fileURL: makeURL())
        for minute in 0...LANChangeStore.maxEntries { try store.upsert(entry(minute), keeping: [device]) }
        #expect(store.entries.count == 60)
        #expect(store.entries.first?.startedAt == t0.addingTimeInterval(60))

        let full = LANChangeStore(fileURL: makeURL())
        try full.upsert(entry(0, events: 1500), keeping: [device])
        try full.upsert(entry(1, events: 501), keeping: [device])
        #expect(full.entries.map(\.events.count) == [1499, 501])
        #expect(full.entries[0].events.first?.name == "0-1")
    }

    @Test func recordsThatAreGoneAreDropped() throws {
        let store = LANChangeStore(fileURL: makeURL())
        let other = UUID()
        try store.upsert(entry(0, events: 1, record: other), keeping: [device, other])
        try store.upsert(entry(1, events: 1), keeping: [device])
        #expect(store.entries[0].events.isEmpty && store.entries[0].bound.isEmpty && store.entries[0].snapshots.isEmpty)
        try store.remove(recordID: device)
        #expect(store.entries.allSatisfy { $0.events.isEmpty && $0.seen.isEmpty })
    }

    @Test func aNewerFileIsNotOverwritten() throws {
        let url = makeURL()
        try write(#"{"schema":2,"scans":"other"}"#, to: url)
        let store = LANChangeStore(fileURL: url)
        store.load()
        #expect(throws: (any Error).self) { try store.upsert(entry(0), keeping: [device]) }
        #expect(try String(contentsOf: url, encoding: .utf8) == #"{"schema":2,"scans":"other"}"#)
    }

    @Test func aCorruptFileIsMovedAsideAndDeleteAllRemovesBoth() throws {
        let url = makeURL()
        try write("not json", to: url)
        let store = LANChangeStore(fileURL: url)
        store.load()
        let folder = url.deletingLastPathComponent().path
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder).map { $0.hasPrefix("changes.corrupt-") } == [true])
        try store.upsert(entry(0), keeping: [device])
        try store.deleteAll()
        #expect(try FileManager.default.contentsOfDirectory(atPath: folder).isEmpty)
        #expect(store.entries.isEmpty)
    }

    @Test func aBadEntryIsSkippedAndMissingFieldsHaveDefaults() throws {
        let url = makeURL()
        try write(#"{"schema":1,"scans":[{"startedAt":"2027-01-15T08:00:00Z","network":{"subnet":"192.168.1.0/24"}},{"startedAt":5}]}"#, to: url)
        let store = LANChangeStore(fileURL: url)
        store.load()
        #expect(store.entries.count == 1)
        #expect(store.entries.first?.updatedAt == t0)
        #expect(store.entries.first?.events.isEmpty == true)
    }
}
