import Testing
import Foundation
@testable import mDNSShark

@MainActor
@Suite("One computer, a private address per network")
struct LANNameJoinTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let home = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:01")
    private let work = LANNetwork(subnet: "10.0.0.0/24", gatewayMAC: "3c:aa:00:00:00:02")
    private let homeMAC = "02:11:22:33:44:01"
    private let workMAC = "02:11:22:33:44:02"
    private let host = "Studio-Desk.local."

    private let defaults = UserDefaults(suiteName: "LANNameJoinTests.\(UUID().uuidString)")!
    private var pins: TopologyPins { TopologyPins(raw: defaults.string(forKey: TopologyPins.storageKey) ?? "") }

    private func inventory(at url: URL? = nil) -> LANInventory {
        let url = url ?? FileManager.default.temporaryDirectory.appendingPathComponent("lan-join-\(UUID().uuidString)/devices.json")
        return LANInventory(store: LANInventoryStore(fileURL: url), debounce: .seconds(60), defaults: defaults)
    }

    private func pin(_ record: UUID) {
        var pins = pins
        pins.toggle(recordID: record, ip: "10.0.0.7", network: work)
        defaults.set(pins.raw, forKey: TopologyPins.storageKey)
    }

    private func obs(_ ip: String, mac: String?, host: String, type: String? = "computer", at: TimeInterval = 0,
                     own: Bool = false, settled: Bool = true) -> LANObservation {
        LANObservation(name: host, ip: ip, ipv4s: [ip], macs: [mac].compactMap { $0 }, hostNames: [host], type: type,
                       settled: settled, seenAt: t0 + at, isOwnPhone: own)
    }

    private func scan(_ inv: LANInventory, _ network: LANNetwork, _ rows: LANObservation...) {
        inv.scanDidFinish(LANScanInput(observations: rows, network: network, macsHidden: false))
    }

    private func listed(_ inv: LANInventory, _ rows: LANObservation...) -> [LANRecord] {
        inv.offlineRecords(liveRowIDs: rows.map(\.rowID), isScanning: false)
    }

    /// The device seen and named at home.
    private func namedAtHome(_ host: String, mac: String? = "02:11:22:33:44:01", type: String? = "computer", own: Bool = false) -> (LANInventory, UUID) {
        let inv = inventory()
        let row = obs("192.168.1.20", mac: mac, host: host, type: type, own: own)
        scan(inv, home, row)
        inv.save(LANEdit(name: "Desk"), forRow: row.rowID)
        inv.setFCCID("ABC123", isModule: false, forRow: row.rowID)
        return (inv, inv.record(forRow: row.rowID)!.id)
    }

    private func expectKeptApart(_ inv: LANInventory, _ id: UUID, _ row: LANObservation, sourceLocation: SourceLocation = #_sourceLocation) {
        #expect(inv.record(forRow: row.rowID)?.id != id, sourceLocation: sourceLocation)
        #expect(inv.record(forRow: row.rowID)?.fccID == nil, sourceLocation: sourceLocation)
        #expect(listed(inv, row).map(\.id).contains(id), sourceLocation: sourceLocation)
        #expect(inv.possiblyLiveRecordIDs(liveRowIDs: [row.rowID]).contains(id), sourceLocation: sourceLocation)
    }

    @Test("the saved name follows the computer to another network, and back") func joins() {
        let (inv, id) = namedAtHome(host)
        let away = obs("10.0.0.7", mac: workMAC, host: "studio-desk.local", at: 100)
        scan(inv, work, away)
        #expect(inv.record(forRow: away.rowID)?.id == id)
        #expect(inv.record(forRow: away.rowID)?.fccID == "ABC123")
        #expect(listed(inv, away).isEmpty)
        #expect(inv.possiblyLiveRecordIDs(liveRowIDs: [away.rowID]).isEmpty)

        // Back home with only its address to go by, it is still the same record.
        let back = LANObservation(ip: "192.168.1.31", ipv4s: ["192.168.1.31"], macs: [homeMAC], seenAt: t0 + 200)
        scan(inv, home, back)
        #expect(inv.record(forRow: back.rowID)?.id == id)
        #expect(inv.records.count == 1)
        #expect(inv.records.first?.userName == "Desk")
        #expect(Set(inv.records.first?.identifiers.filter { $0.kind == .mac }.map(\.value) ?? []) == [homeMAC, workMAC])
    }

    @Test("an unnamed record made there by an older version folds into the saved one") func foldsExistingDuplicate() {
        let inv = inventory()
        let first = obs("10.0.0.7", mac: workMAC, host: host, at: -100)
        scan(inv, work, first)
        let row = obs("192.168.1.20", mac: homeMAC, host: host)
        scan(inv, home, row)
        inv.save(LANEdit(name: "Desk"), forRow: row.rowID)
        let id = inv.record(forRow: row.rowID)!.id
        #expect(inv.records.count == 2)

        let away = obs("10.0.0.7", mac: workMAC, host: host, at: 100)
        scan(inv, work, away)
        #expect(inv.record(forRow: away.rowID)?.id == id)
        #expect(inv.records.map(\.id) == [id])
        #expect(inv.records.first?.firstSeen == t0 - 100)
    }

    @Test("folding the duplicate keeps its change history and its pin") func foldKeepsHistory() {
        let inv = inventory()
        let first = obs("10.0.0.7", mac: workMAC, host: host, at: -100), other = obs("10.0.0.9", mac: "02:11:22:33:44:09", host: "lamp.local", at: -100)
        scan(inv, work, first, other)
        let duplicate = inv.record(forRow: first.rowID)!.id
        pin(duplicate)
        let row = obs("192.168.1.20", mac: homeMAC, host: host)
        scan(inv, home, row)
        inv.save(LANEdit(name: "Desk"), forRow: row.rowID)
        let id = inv.record(forRow: row.rowID)!.id

        scan(inv, work, obs("10.0.0.7", mac: workMAC, host: host, at: 100), obs("10.0.0.9", mac: "02:11:22:33:44:09", host: "lamp.local", at: 100))
        #expect(inv.historyEntries.count == 3)
        #expect(inv.historyEntries.first?.bound.contains(id) == true)
        #expect(inv.historyEntries.first?.seen.contains(id) == true)
        #expect(!inv.historyEntries.contains { $0.bound.contains(duplicate) || $0.seen.contains(duplicate) })
        #expect(pins.contains(recordID: id, ip: "192.168.1.20", network: home))
    }

    @Test("forgetting a device drops its pin, a file that could not be read does not") func pinsOfMissingRecords() throws {
        let (inv, id) = namedAtHome(host)
        let elsewhere = UUID()
        pin(id)
        pin(elsewhere)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("lan-join-\(UUID().uuidString)/devices.json")
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        for broken in ["{\"schema\": 99}", "not json"] {
            try Data(broken.utf8).write(to: url)
            _ = inventory(at: url)
            #expect(pins.contains(recordID: id, ip: "", network: nil))
        }
        // The next launch reads the saved devices, so only the pin of a record that is gone goes.
        _ = inventory(at: inv.store.fileURL)
        #expect(pins.contains(recordID: id, ip: "", network: nil))
        #expect(!pins.contains(recordID: elsewhere, ip: "", network: nil))
        inv.forget(recordID: id)
        #expect(pins.isEmpty)
    }

    @Test("without any MAC, as on most iPhones, the name alone joins and leads back") func noMACs() {
        let (inv, id) = namedAtHome(host, mac: nil)
        let away = obs("10.0.0.7", mac: nil, host: host, at: 100)
        scan(inv, work, away)
        #expect(inv.record(forRow: away.rowID)?.id == id)
        let back = obs("192.168.1.31", mac: nil, host: host, at: 200)
        scan(inv, home, back)
        #expect(inv.record(forRow: back.rowID)?.id == id)
        #expect(inv.records.count == 1)
    }

    @Test("a row with the name does not join while the saved device is live by its MAC") func savedDeviceIsLive() {
        let (inv, id) = namedAtHome(host, mac: "3c:22:fb:00:00:01")
        let itself = LANObservation(ip: "10.0.0.6", ipv4s: ["10.0.0.6"], macs: ["3c:22:fb:00:00:01"], seenAt: t0 + 100)
        let other = obs("10.0.0.7", mac: workMAC, host: host, at: 100)
        for rows in [[itself, other], [other, itself]] {
            inv.scanDidFinish(LANScanInput(observations: rows, network: work, macsHidden: false))
            #expect(inv.record(forRow: itself.rowID)?.id == id)
            #expect(inv.record(forRow: other.rowID)?.id != id)
        }
    }

    @Test("default names never join", arguments: ["iPhone.local", "MacBook-Pro.local.", "macbook-pro-2.local", "mac.lan", "Android-14.local", "printer",
                                                             "raspberrypi.local", "NAS-2.local", "laptop"])
    func genericNames(name: String) {
        let (inv, id) = namedAtHome(name)
        let stranger = obs("10.0.0.7", mac: workMAC, host: name, at: 100)
        scan(inv, work, stranger)
        expectKeptApart(inv, id, stranger)
    }

    @Test("two live rows with the name join neither") func twoLiveRows() {
        let (inv, id) = namedAtHome(host)
        let a = obs("10.0.0.7", mac: workMAC, host: host, at: 100), b = obs("10.0.0.8", mac: "02:11:22:33:44:03", host: host, at: 100, settled: false)
        scan(inv, work, a, b)
        expectKeptApart(inv, id, a)
    }

    @Test("two saved records with the name join neither") func twoSavedRecords() {
        let (inv, id) = namedAtHome(host)
        let third = LANNetwork(subnet: "172.16.0.0/24", gatewayMAC: "3c:aa:00:00:00:03")
        // A different type keeps this one apart, then the user names it too.
        let other = obs("172.16.0.5", mac: "02:11:22:33:44:05", host: host, type: "printer", at: 50)
        scan(inv, third, other)
        inv.save(LANEdit(name: "Other desk"), forRow: other.rowID)
        #expect(inv.records.count == 2)

        let away = obs("10.0.0.7", mac: workMAC, host: host, at: 100)
        scan(inv, work, away)
        expectKeptApart(inv, id, away)
        #expect(inv.possiblyLiveRecordIDs(liveRowIDs: [away.rowID]).count == 2)
    }

    @Test("different hardware addresses never join") func globalMACContradicts() {
        let (inv, id) = namedAtHome(host, mac: "3c:22:fb:00:00:01")
        let away = obs("10.0.0.7", mac: "3c:22:fb:00:00:02", host: host, at: 100)
        scan(inv, work, away)
        expectKeptApart(inv, id, away)
    }

    @Test("different device types never join, an unknown type does not count") func typeContradicts() {
        let (inv, id) = namedAtHome(host)
        let tv = obs("10.0.0.7", mac: workMAC, host: host, type: "tv", at: 100)
        scan(inv, work, tv)
        expectKeptApart(inv, id, tv)

        let (other, otherID) = namedAtHome(host)
        let unknown = obs("10.0.0.7", mac: workMAC, host: host, type: "unknown", at: 100)
        scan(other, work, unknown)
        #expect(other.record(forRow: unknown.rowID)?.id == otherID)
    }

    @Test("a payment terminal joins the record saved under the type its services gave it") func paymentTerminalJoins() {
        let (inv, id) = namedAtHome(host, type: "printer")
        let terminal = obs("10.0.0.7", mac: workMAC, host: host, type: "paymentTerminal", at: 100)
        scan(inv, work, terminal)
        #expect(inv.record(forRow: terminal.rowID)?.id == id)
    }

    @Test("another device with the phone's name is not this phone") func ownPhone() {
        let (inv, id) = namedAtHome("field-unit.local", type: "phone", own: true)
        let stranger = obs("10.0.0.7", mac: workMAC, host: "field-unit.local", type: "phone", at: 100)
        scan(inv, work, stranger)
        #expect(inv.record(forRow: stranger.rowID)?.id != id)
    }

    @Test("a row still being checked shows the saved record without writing it") func unsettledRowBinds() {
        let (inv, id) = namedAtHome(host)
        let before = inv.records
        let away = obs("10.0.0.7", mac: workMAC, host: host, at: 100, settled: false)
        scan(inv, work, away)
        #expect(inv.record(forRow: away.rowID)?.id == id)
        #expect(inv.records == before)
    }
}
