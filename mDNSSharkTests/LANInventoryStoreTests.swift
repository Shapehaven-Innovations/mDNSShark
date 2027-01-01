import Testing
import Foundation
import DeviceFingerprint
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

    // MARK: last seen values

    private func file(_ lastObserved: String, _ name: String = "Lamp") -> Data {
        Data("""
        {"schema":1,"devices":[{"id":"00000000-0000-0000-0000-000000000001","userName":"\(name)","notes":"n","firstSeen":"2026-01-02T03:04:05Z","lastSeen":"2026-02-02T03:04:05.123Z",
        "identifiers":[{"kind":"mac","value":"02:00:00:00:00:01","network":{"subnet":"192.168.1.0/24","gatewayUDNs":[]}}],"keptSeparate":[],"lastObserved":\(lastObserved)}]}
        """.utf8)
    }

    private func fact(_ label: String, _ value: String, port: Int? = 80, device: Bool = false) -> DeviceFact? {
        DeviceFact(label: label, value: value, source: .portBanner, port: port, isDeviceLabel: device)
    }

    @Test func aFileFromAnOlderVersionLoadsWhole() throws {
        let loaded = try LANInventoryStore.decodeLenient(file(#"{"name":"lamp.local","ip":"192.168.1.30","manufacturer":"Acme","type":"smartHome"}"#))
        let r = try #require(loaded.records.first)
        #expect(loaded.skipped == 0 && r.id.uuidString.hasSuffix("0001") && r.userName == "Lamp" && r.notes == "n" && r.identifiers.count == 1)
        #expect(r.firstSeen < r.lastSeen && r.lastObserved == LANLastObserved(name: "lamp.local", ip: "192.168.1.30", manufacturer: "Acme", type: "smartHome"))
    }

    @Test func aBadValueNeverCostsTheDevice() throws {
        let bad = [#"{"name":"lamp.local","facts":7}"#, #"{"name":"lamp.local","facts":{},"loginFacts":"x","loginCheckedAt":"soon","openPorts":["a"],"system":1,"model":[]}"#]
        for text in bad {
            let loaded = try LANInventoryStore.decodeLenient(file(text))
            #expect(loaded.skipped == 0 && loaded.records.first?.userName == "Lamp" && loaded.records.first?.lastObserved == LANLastObserved(name: "lamp.local"))
        }
        let facts = #"{"name":"lamp.local","facts":[{"label":"Title","value":"A","source":"portBanner","port":80},{"label":"New","value":"B","source":"futureProbe"},{"label":"Name","value":"C","source":"netBIOS"}]}"#
        let kept = try #require(try LANInventoryStore.decodeLenient(file(facts)).records.first?.lastObserved.facts)
        #expect(kept.map(\.value) == ["A", "C", "1 more value"] && kept.last?.appLabel == DeviceFact.notKept)
    }

    /// What 1.15 reads of a device.
    private struct OlderObserved: Decodable { var name: String?, ip: String?, manufacturer: String?, type: String? }
    private struct OlderRecord: Decodable {
        var id: UUID, userName: String?, notes: String?, firstSeen: Date, lastSeen: Date, identifiers: [LANIdentifier], lastObserved: OlderObserved?
    }
    private struct OlderFile: Decodable { var schema: Int, devices: [OlderRecord] }

    @Test func anOlderVersionStillReadsEveryDevice() throws {
        var full = record("Lamp")
        full.lastObserved = LANLastObserved(name: "lamp.local", ip: "192.168.1.30", manufacturer: "Acme", type: "smartHome", system: "Linux", model: "L1", openPorts: [80],
                                            facts: [fact("Title", "NAS")].compactMap { $0 }, loginFacts: [fact("Host key", "k", port: 22)].compactMap { $0 }, loginCheckedAt: t0)
        let data = try LANInventoryStore.encode([full, record("Hall")])
        #expect(try LANInventoryStore.decodeLenient(data).records.first == full)
        let old = try LANJSON.decoder().decode(OlderFile.self, from: data)
        #expect(old.schema == 1 && old.devices.map(\.userName) == ["Lamp", "Hall"] && old.devices.map(\.identifiers) == [full.identifiers, full.identifiers])
        #expect(old.devices.first?.lastObserved?.name == "lamp.local" && old.devices.first?.lastSeen == t0)
    }

    @Test func theLargestSavedDeviceIsBounded() throws {
        // More ports than a scan asks; every port that lost values keeps one row that says so.
        let flood = (0..<1_500).compactMap { fact("F\($0)", String(repeating: "/", count: 4_096), port: $0 % 60) }
        var r = record("Lamp")
        r.lastObserved.facts = DeviceFact.forSaving(flood, notKept: [:])
        r.lastObserved.loginFacts = DeviceFact.forSaving(flood, notKept: [:])
        #expect(try LANInventoryStore.encode([r]).count < 220_000)
        r.lastObserved = LANLastObserved(facts: DeviceFact.forSaving((0..<1_500).compactMap { fact("F\($0)", "x") }, notKept: [:]))
        #expect(try LANInventoryStore.encode([r]).count < 80_000)
    }

    @Test func resetLeavesNoValueInTheFile() throws {
        let url = dir().appendingPathComponent("devices.json"), store = LANInventoryStore(fileURL: url)
        store.load()
        var r = record("Lamp")
        r.lastObserved.facts = [fact("Set-Cookie", "sid=secret-1")].compactMap { $0 }
        try store.replace(with: [r, record("Hall")])
        #expect(try String(contentsOf: url, encoding: .utf8).contains("sid=secret-1"))
        try store.remove(id: r.id)
        #expect(try !String(contentsOf: url, encoding: .utf8).contains("sid=secret-1") && store.records.count == 1)
    }

    private final class Tasks: BackgroundTaskAsserting {
        var held = 0, begun = 0
        func begin(expiration: @escaping @MainActor () -> Void) -> BackgroundTaskToken? {
            (held, begun) = (held + 1, begun + 1)
            return BackgroundTaskToken(rawValue: begun)
        }
        func end(_ token: BackgroundTaskToken) { held -= 1 }
    }

    private func saved(_ store: LANInventoryStore, _ records: [LANRecord]) async throws -> (any Error)? {
        try await withCheckedThrowingContinuation { done in
            do { try store.save(records) { done.resume(returning: $0) } } catch { done.resume(throwing: error) }
        }
    }

    @Test func theLaterOfTwoQuickSavesIsOnDisk() throws {
        let url = dir().appendingPathComponent("devices.json"), store = LANInventoryStore(fileURL: url)
        store.load()
        var large = record("First")
        large.lastObserved.facts = (0..<200).compactMap { fact("F\($0)", String(repeating: "x", count: 300)) }
        let first = (0..<50).map { _ in
            var r = large
            r.id = UUID()
            return r
        }
        try store.save(first)
        try store.save([record("Second")])
        #expect(store.records.map(\.userName) == ["Second"])
        // A load waits for what was saved before it, also from another store.
        let again = LANInventoryStore(fileURL: url)
        again.load()
        #expect(again.records == store.records)
        // A change that waits for its result comes after the saves before it.
        try store.save(first)
        try store.replace(with: [record("Third")])
        again.load()
        #expect(again.records.map(\.userName) == ["Third"])
        try store.save(first)
        try store.deleteAll()
        again.load()
        #expect(again.records.isEmpty && !FileManager.default.fileExists(atPath: url.path))
    }

    @Test func aSaveHoldsTheAppUntilItIsOnDisk() async throws {
        let tasks = Tasks(), url = dir().appendingPathComponent("devices.json")
        let store = LANInventoryStore(fileURL: url, backgroundTasks: tasks)
        store.load()
        try store.save([record("A")])
        #expect(tasks.held == 1)
        #expect(try await saved(store, [record("B")]) == nil)
        #expect(tasks.held == 0 && tasks.begun == 2 && FileManager.default.fileExists(atPath: url.path))
    }

    @Test func aFailedSaveIsReportedAndMadeGood() async throws {
        let base = dir(), blocker = base.appendingPathComponent("LAN")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
        try Data().write(to: blocker)
        let tasks = Tasks(), store = LANInventoryStore(fileURL: blocker.appendingPathComponent("devices.json"), backgroundTasks: tasks)
        store.load()
        let r = record("A")
        #expect(try await saved(store, [r]) != nil)
        #expect(store.needsSave && tasks.held == 0 && store.records == [r])
        try FileManager.default.removeItem(at: blocker)
        #expect(try await saved(store, store.records) == nil)
        let again = LANInventoryStore(fileURL: store.fileURL)
        again.load()
        #expect(!store.needsSave && again.records == [r])
    }

    @Test func aHundredDevicesSaveQuickly() throws {
        let store = LANInventoryStore(fileURL: dir().appendingPathComponent("devices.json"))
        store.load()
        let facts = (0..<200).compactMap { fact("F\($0)", String(repeating: "x", count: 100)) }
        let records = (0..<100).map { n in
            var r = record("D\(n)")
            r.lastObserved.facts = facts
            return r
        }
        let time = try ContinuousClock().measure { try store.replace(with: records) }
        #expect(time < .milliseconds(500))
        var changed = records
        changed[0].notes = "new"
        // What a scan saves costs the screen next to nothing.
        let onScreen = try ContinuousClock().measure { try store.save(changed) }
        #expect(onScreen < .milliseconds(50))
    }

    @Test func theSavedPageSaysWhichScanItsValuesAreFrom() {
        var values = LANLastObserved(name: "lamp.local")
        #expect(SavedValues.origin(values) == "These are the values from the last scan that heard this device.")
        (values.facts, values.checkedAt) = ([], t0)
        #expect(SavedValues.origin(values) == "Name, address, manufacturer and type are from the last scan that heard this device. System, model, open ports and the values below them are from the last scan that checked it, \(t0.formatted(date: .abbreviated, time: .shortened)).")
    }
}
