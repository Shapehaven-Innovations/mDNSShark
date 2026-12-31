import Testing
import Foundation
@testable import WidgetSnapshot

@Suite("Snapshot coding")
struct SnapshotCodingTests {
    static let brief = DeviceBrief(key: "aa:bb:cc:dd:ee:ff", name: "Living Room", ip: "192.168.1.34", mac: "AA:BB:CC:DD:EE:FF", isListed: true,
                                   symbol: "tv", firstSeen: Date(timeIntervalSince1970: 1_000_000.25), lastSeen: Date(timeIntervalSince1970: 1_000_500))
    static let sample = WidgetSnapshot(version: 1, scannedAt: Date(timeIntervalSince1970: 1_000_500.5), subnet: "192.168.1.0/24",
        counts: StatusCounts(total: 14, secure: 9, warning: 2, critical: 1, pending: 0),
        typeCounts: ["TV": 1, "Router": 1], history: [], newDevices: [brief])

    @Test("snapshot round trips exactly, fractional dates included")
    func roundTrip() throws {
        let data = try SnapshotCoding.encode(Self.sample)
        #expect(SnapshotCoding.decodeVersioned(WidgetSnapshot.self, from: data, supported: WidgetSnapshot.schemaVersion) == .loaded(Self.sample))
    }

    @Test("unknown keys are ignored")
    func unknownKeys() throws {
        var json = try JSONSerialization.jsonObject(with: SnapshotCoding.encode(Self.sample)) as! [String: Any]
        json["interfaces"] = ["future"]
        let data = try JSONSerialization.data(withJSONObject: json)
        #expect(SnapshotCoding.decodeVersioned(WidgetSnapshot.self, from: data, supported: 1) == .loaded(Self.sample))
    }

    @Test("a snapshot written by 1.15, with map data, still loads")
    func olderSnapshotLoads() throws {
        var json = try #require(JSONSerialization.jsonObject(with: SnapshotCoding.encode(Self.sample)) as? [String: Any])
        json["topology"] = json["newDevices"]
        json["topologyOverflow"] = 2
        json["ownDeviceKey"] = "ip:192.168.1.20"
        #expect(SnapshotCoding.decodeVersioned(WidgetSnapshot.self, from: try JSONSerialization.data(withJSONObject: json), supported: 1) == .loaded(Self.sample))
    }

    @Test("a higher version is rejected with its number, even if the rest would not decode")
    func higherVersionRejected() {
        let data = Data(#"{"version": 2, "somethingNew": true}"#.utf8)
        #expect(SnapshotCoding.decodeVersioned(WidgetSnapshot.self, from: data, supported: 1) == .newer(version: 2))
    }

    @Test("garbage reads as missing")
    func garbageIsMissing() {
        #expect(SnapshotCoding.decodeVersioned(WidgetSnapshot.self, from: Data("nope".utf8), supported: 1) == .missing)
    }

    @Test("a new device saved before last seen existed still loads")
    func olderBriefLoads() throws {
        var json = try #require(JSONSerialization.jsonObject(with: SnapshotCoding.encode(Self.sample)) as? [String: Any])
        json["newDevices"] = [["key": "aa", "name": "TV", "ip": "192.168.1.34", "typeLabel": "TV", "symbol": "tv", "status": "pending",
                               "offNetwork": false, "isGateway": false, "firstSeen": 1_000_000]]
        guard case .loaded(let s) = SnapshotCoding.decodeVersioned(WidgetSnapshot.self, from: try JSONSerialization.data(withJSONObject: json), supported: 1) else {
            Issue.record("did not load")
            return
        }
        #expect(s.newDevices.first?.name == "TV" && s.newDevices.first?.lastSeen == nil)
    }

    @Test("every shipped widget is reloaded")
    func kinds() {
        #expect(WidgetKind.all == ["devices", "security", "newDevices"])
    }

    @Test("a snapshot with a Bluetooth summary round trips")
    func roundTripWithBluetooth() throws {
        var s = Self.sample
        s.bluetooth = BluetoothSummary(scannedAt: Date(timeIntervalSince1970: 1_000_400), nearby: 7)
        let data = try SnapshotCoding.encode(s)
        #expect(SnapshotCoding.decodeVersioned(WidgetSnapshot.self, from: data, supported: WidgetSnapshot.schemaVersion) == .loaded(s))
    }

    @Test("an old snapshot without the bluetooth key decodes with nil")
    func oldSnapshotWithoutBluetoothKeyDecodesNil() throws {
        let data = try SnapshotCoding.encode(Self.sample)
        let json = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect(json["bluetooth"] == nil)
        guard case .loaded(let decoded) = SnapshotCoding.decodeVersioned(WidgetSnapshot.self, from: data, supported: 1) else {
            Issue.record("did not load")
            return
        }
        #expect(decoded.bluetooth == nil)
    }

    @Test("the schema version stays 1")
    func versionStaysOne() {
        #expect(WidgetSnapshot.schemaVersion == 1)
    }
}
