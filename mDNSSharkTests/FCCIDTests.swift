import Foundation
import Testing
@testable import mDNSShark

@Suite("FCC ID parsing and lookup")
struct FCCIDTests {
    @Test("Typed text is uppercased and stripped of spaces and punctuation")
    func normalizes() {
        #expect(FCCID.normalize(" bcg-e3085a ") == "BCG-E3085A")
        #expect(FCCID.normalize("2ab cd: cam.100") == "2ABCDCAM100")
    }

    @Test("Junk and out of range lengths are rejected", arguments: ["", "----", "A", "-ABC1", "ABCDEFGHIJKLMNOPQRST"])
    func rejects(_ value: String) {
        #expect(!FCCID.isValid(value))
    }

    @Test("A grantee code is 5 characters when it starts with a digit, else 3")
    func granteeCode() {
        #expect(FCCID.granteeCode(of: "BCG-E3085A") == "BCG")
        #expect(FCCID.granteeCode(of: "2ABCD-CAM100") == "2ABCD")
    }

    @Test("The filing link carries the ID as typed")
    func filingURL() {
        #expect(FCCID.filingURL("BCG-E3085A")?.absoluteString == "https://fccid.io/BCG-E3085A")
        #expect(FCCID.filingURL("bad id/../x") == nil)
    }

    @Test("A label's text yields the ID after the FCC ID caption")
    func scans() {
        #expect(FCCID.scan("MODEL CAM100\nFCC ID: 2ABCD-CAM100\nIC: 123") == FCCID.Match(id: "2ABCD-CAM100", isModule: false))
        #expect(FCCID.scan("Contains FCC ID\n2AC7Z-ESPC3") == FCCID.Match(id: "2AC7Z-ESPC3", isModule: true))
        #expect(FCCID.scan("FCCID:BCG-E3085A") == FCCID.Match(id: "BCG-E3085A", isModule: false))
    }

    @Test("Longer module wording and text between caption and code are handled")
    func scansVariants() {
        #expect(FCCID.scan("Contains Transmitter Module FCC ID: 2AC7Z-ESPC3")?.isModule == true)
        #expect(FCCID.scan("Package contains: 1 camera, 1 cable\nFCC ID: 2ABCD-CAM100")?.isModule == false)
        #expect(FCCID.scan("FCC ID:\nMODEL: X1\n2ABCD-CAM100")?.id == "2ABCD-CAM100")
    }

    @Test("Text without a captioned ID yields nothing", arguments: ["MODEL CAM100", "FCC ID NUMBER", "FCC Part 15"])
    func scanMisses(_ text: String) {
        #expect(FCCID.scan(text) == nil)
    }

    @Test("Company names come from the bundled list")
    func grantees() {
        let database = FCCGranteeDatabase(text: "BCG\tApple Inc.\n2ABCD\tExample Devices\nbroken line\n")
        #expect(database.name(forFCCID: "BCG-E3085A") == "Apple Inc.")
        #expect(database.name(forFCCID: "2ABCD-CAM100") == "Example Devices")
        #expect(database.name(forFCCID: "ZZZ-1") == nil)
        #expect(FCCGranteeDatabase.shared.name(forFCCID: "BCG-E3085A") == "Apple Inc.")
    }
}

@Suite("FCC ID on saved devices")
@MainActor
struct FCCSavedRecordTests {
    private let url = FileManager.default.temporaryDirectory.appendingPathComponent("fcc-\(UUID().uuidString)/devices.json")

    private func inventory(with record: LANRecord) throws -> LANInventory {
        let store = LANInventoryStore(fileURL: url)
        store.load()
        try store.replace(with: [record])
        return LANInventory(store: LANInventoryStore(fileURL: url), debounce: .seconds(60), defaults: .isolated())
    }

    @Test("A record written before FCC IDs still decodes")
    func oldRecord() throws {
        let json = #"{"id":"6F9619FF-8B86-D011-B42D-00C04FC964FF","firstSeen":0,"lastSeen":0}"#
        let record = try JSONDecoder().decode(LANRecord.self, from: Data(json.utf8))
        #expect(record.fccID == nil)
        #expect(record.fccIsModule == nil)
    }

    @Test("Setting an ID persists it and marks the record edited; clearing removes it")
    func setAndClear() throws {
        let record = LANRecord(firstSeen: Date(), lastSeen: Date())
        let inventory = try inventory(with: record)
        inventory.setFCCID("2ABCD-CAM100", isModule: true, forRecord: record.id)

        let reloaded = LANInventoryStore(fileURL: url)
        reloaded.load()
        #expect(reloaded.records.first?.fccID == "2ABCD-CAM100")
        #expect(reloaded.records.first?.fccIsModule == true)
        #expect(reloaded.records.first?.isEdited == true)

        inventory.setFCCID(nil, isModule: false, forRecord: record.id)
        #expect(inventory.records.first?.fccID == nil)
        #expect(inventory.records.first?.isEdited == false)
    }

    @Test("Editing the name keeps the FCC ID")
    func editKeepsID() throws {
        var record = LANRecord(firstSeen: Date(), lastSeen: Date())
        record.fccID = "BCG-E3085A"
        let inventory = try inventory(with: record)
        _ = inventory.save(LANEdit(name: "Camera"), forRecord: record.id)
        #expect(inventory.records.first?.fccID == "BCG-E3085A")
    }
}

@Suite("FCC ID survives scans and pruning")
struct FCCRetentionTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let net = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:01")

    @Test("A rescan that matches the record keeps its FCC ID and module flag")
    func rescanKeepsID() {
        let mac = "3c:22:fb:00:00:01"
        var record = LANRecord(firstSeen: t0, lastSeen: t0,
                               identifiers: [LANIdentifier(kind: .mac, value: mac, network: net)])
        record.fccID = "2ABCD-CAM100"
        record.fccIsModule = true
        let seen = LANObservation(ip: "192.168.1.20", ipv4s: ["192.168.1.20"], macs: [mac], settled: true,
                                  answered: true, seenAt: t0 + 60)
        let result = LANMatcher.reconcile([seen], records: [record], network: net)
        let kept = result.records.first { $0.id == record.id }
        #expect(kept?.fccID == "2ABCD-CAM100")
        #expect(kept?.fccIsModule == true)
    }

    @Test("Pruning never drops a record that holds only an FCC ID")
    func pruneKeepsID() {
        var fcc = LANRecord(firstSeen: t0, lastSeen: t0)
        fcc.fccID = "BCG-E3085A"
        let filler = (0..<5).map { LANRecord(firstSeen: t0, lastSeen: t0 + Double($0 + 1)) }
        let out = LANMatcher.prune([fcc] + filler, keeping: [], limit: 2)
        #expect(out.contains { $0.id == fcc.id })
        #expect(out.count == 3)
    }
}
