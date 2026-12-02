import Testing
import Foundation
@testable import mDNSShark

@MainActor
@Suite("LAN inventory store")
struct LANInventoryStoreTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    func dir() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("lan-\(UUID().uuidString)")
    }

    func record(_ name: String? = nil) -> LANRecord {
        LANRecord(userName: name, firstSeen: t0, lastSeen: t0, identifiers: [
            LANIdentifier(kind: .host, value: "lamp.local", network: LANNetwork(subnet: "192.168.1.0/24"))])
    }

    func files(in d: URL, containing s: String) -> [URL] {
        ((try? FileManager.default.contentsOfDirectory(at: d, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.lastPathComponent.contains(s) }
    }

    @Test func appSupportPathEndsInLANDevices() {
        #expect(LANInventoryStore.appSupport().fileURL.path.hasSuffix("LAN/devices.json"))
    }

    @Test func roundTripsAndWritesSchemaEnvelope() throws {
        let url = dir().appendingPathComponent("devices.json")
        let store = LANInventoryStore(fileURL: url)
        store.load()
        #expect(store.isWritable && store.records.isEmpty)
        let r = record("Lamp")
        try store.replace(with: [r])
        let json = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
        #expect(json?["schema"] as? Int == 1)
        let again = LANInventoryStore(fileURL: url)
        again.load()
        #expect(again.records == [r])
    }

    @Test func unchangedWriteIsSkipped() throws {
        let url = dir().appendingPathComponent("devices.json")
        let store = LANInventoryStore(fileURL: url)
        store.load()
        try store.replace(with: [record("A")])
        let old = Date(timeIntervalSince1970: 1_000_000)
        try FileManager.default.setAttributes([.modificationDate: old], ofItemAtPath: url.path)
        try store.replace(with: store.records)
        let mtime = try FileManager.default.attributesOfItem(atPath: url.path)[.modificationDate] as? Date
        #expect(mtime == old)
    }

    @Test func failedWriteLeavesRecordsUnchanged() throws {
        let base = dir()
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        let blocker = base.appendingPathComponent("LAN")
        try Data().write(to: blocker)
        let store = LANInventoryStore(fileURL: blocker.appendingPathComponent("devices.json"))
        store.load()
        #expect(throws: (any Error).self) { try store.replace(with: [record()]) }
        #expect(store.records.isEmpty)
    }

    @Test func removeDeletesOneRecord() throws {
        let url = dir().appendingPathComponent("devices.json")
        let store = LANInventoryStore(fileURL: url)
        store.load()
        let a = record("A"), b = record("B")
        try store.replace(with: [a, b])
        try store.remove(id: a.id)
        #expect(store.records == [b])
    }

    @Test func unreadableFileBlocksWrites() throws {
        let url = dir().appendingPathComponent("devices.json")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        let store = LANInventoryStore(fileURL: url)
        store.load()
        #expect(!store.isWritable)
        #expect(throws: (any Error).self) { try store.replace(with: [record()]) }
        var isDir: ObjCBool = false
        #expect(FileManager.default.fileExists(atPath: url.path, isDirectory: &isDir) && isDir.boolValue)
    }

    @Test func newerSchemaIsNotOverwritten() throws {
        let d = dir()
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        let url = d.appendingPathComponent("devices.json")
        let future = Data(#"{"schema": 99, "devices": [], "extra": true}"#.utf8)
        try future.write(to: url)
        let store = LANInventoryStore(fileURL: url)
        store.load()
        #expect(!store.isWritable)
        #expect(store.unavailable == .newerSchema)
        #expect(throws: (any Error).self) { try store.replace(with: [record()]) }
        #expect(try Data(contentsOf: url) == future)
        #expect(files(in: d, containing: "corrupt").isEmpty)
    }

    @Test func corruptFileIsMovedAside() throws {
        let d = dir()
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        let url = d.appendingPathComponent("devices.json")
        let junk = Data("not json".utf8)
        try junk.write(to: url)
        let store = LANInventoryStore(fileURL: url)
        store.load()
        #expect(store.isWritable && store.records.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: url.path))
        let aside = files(in: d, containing: "devices.corrupt-")
        #expect(aside.count == 1)
        #expect(try Data(contentsOf: aside[0]) == junk)
        try store.replace(with: [record()])
        #expect(FileManager.default.fileExists(atPath: url.path))
    }

    @Test func badEntryKeepsOriginalCopy() throws {
        let d = dir()
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        let url = d.appendingPathComponent("devices.json")
        let good = record("Good")
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        let goodJSON = String(data: try enc.encode(good), encoding: .utf8)!
        let original = Data(#"{"schema":1,"devices":[\#(goodJSON),{"id":"nope"}]}"#.utf8)
        try original.write(to: url)
        let store = LANInventoryStore(fileURL: url)
        store.load()
        #expect(store.records == [good])
        #expect(files(in: d, containing: "corrupt").isEmpty)
        try store.replace(with: [good, record("Second")])
        let aside = files(in: d, containing: "devices.corrupt-")
        #expect(aside.count == 1)
        #expect(try Data(contentsOf: aside[0]) == original)
    }

    @Test func decodesAnOlderFileLackingLaterFields() throws {
        let d = dir()
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        let url = d.appendingPathComponent("devices.json")
        let id = UUID().uuidString
        let json = """
        {"schema":1,"devices":[{"id":"\(id)","firstSeen":"2027-01-15T08:00:00Z","lastSeen":"2027-01-15T09:00:00Z",
        "identifiers":[{"kind":"host","value":"lamp.local","network":{"subnet":"192.168.1.0/24"}}]}]}
        """
        try Data(json.utf8).write(to: url)
        let store = LANInventoryStore(fileURL: url)
        store.load()
        #expect(store.records.count == 1)
        let r = store.records[0]
        #expect(r.notes == "" && r.icon == nil && r.known == nil && r.linkID == nil && r.keptSeparate.isEmpty)
        #expect(r.identifiers[0].network.gatewayUDNs.isEmpty)
    }

    @Test func unknownEnvelopeWithNewerSchemaIsNotOverwritten() throws {
        let d = dir()
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        let url = d.appendingPathComponent("devices.json")
        let future = Data(#"{"schema":2,"records":[]}"#.utf8)
        try future.write(to: url)
        let store = LANInventoryStore(fileURL: url)
        store.load()
        #expect(store.unavailable == .newerSchema && !store.isWritable)
        #expect(try Data(contentsOf: url) == future)
        #expect(files(in: d, containing: "corrupt").isEmpty)
    }

    @Test func fractionalDatesRoundTrip() throws {
        let url = dir().appendingPathComponent("devices.json")
        let store = LANInventoryStore(fileURL: url)
        store.load()
        var r = record("A")
        r.firstSeen = Date()
        r.lastSeen = r.firstSeen.addingTimeInterval(0.25)
        try store.replace(with: [r])
        let again = LANInventoryStore(fileURL: url)
        again.load()
        #expect(abs(again.records[0].firstSeen.timeIntervalSince(r.firstSeen)) <= 0.0011)
        #expect(abs(again.records[0].lastSeen.timeIntervalSince(r.lastSeen)) <= 0.0011)
    }

    @Test func rawIdentifierValueRoundTrips() throws {
        let url = dir().appendingPathComponent("devices.json")
        let store = LANInventoryStore(fileURL: url)
        store.load()
        var r = record("A")
        r.identifiers[0].raw = "Lamp.local."
        try store.replace(with: [r])
        let again = LANInventoryStore(fileURL: url)
        again.load()
        #expect(again.records[0].identifiers[0].raw == "Lamp.local.")
    }

    @Test func danglingLinkIsRepairedOnLoad() throws {
        let url = dir().appendingPathComponent("devices.json")
        let writer = LANInventoryStore(fileURL: url)
        writer.load()
        var a = record("A"), b = record("B")
        a.linkID = UUID(); b.linkID = a.linkID
        a.firstSeen = t0 - 100
        try writer.replace(with: [a, b])
        let reader = LANInventoryStore(fileURL: url)
        reader.load()
        #expect(reader.records.allSatisfy { $0.linkID == a.id })
    }
}
