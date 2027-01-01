import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@Suite("Advertisement log export") struct BLEAdvertisementLogExportTests {
    let parser = BLEAdvertisementParser(companies: BLECompanyTable(text: "76\tApple, Inc."), services: BLEServiceNameTable(text: ""))

    func record(name: String?, rssi: Int, at: Date) -> BLEAdvertisementRecord {
        let fields = BLEAdvertisementFields(localName: name, manufacturerData: Data([0x4C, 0x00, 0x10, 0x05]),
                                            serviceUUIDs: ["180F"], txPower: 4, isConnectable: true)
        let sighting = BLESighting(identifier: UUID(), fields: fields, rssi: rssi, at: at)
        return BLEAdvertisementRecord(sighting: sighting, parsed: parser.parse(fields), peripheralID: UUID())
    }

    var twoRecords: [BLEAdvertisementRecord] {
        [record(name: "Sonos, Roam", rssi: -61, at: Date(timeIntervalSince1970: 1_800_000_000.25)),
         record(name: nil, rssi: -80, at: Date(timeIntervalSince1970: 1_800_000_001.5))]
    }

    @Test func csvHasHeaderAndOneLinePerRecord() {
        let csv = BLEAdvertisementLogExport.csv(twoRecords, notKept: 0)
        #expect(csv.hasSuffix("\r\n"))
        let lines = csv.components(separatedBy: "\r\n").filter { !$0.isEmpty }
        #expect(lines.count == 3)
        #expect(lines[0] == BLEAdvertisementLogExport.csvHeader)
        #expect(lines[1].contains("\"Sonos, Roam\""))
        #expect(lines[1].contains(",-61,"))
    }

    @Test func csvDefusesAFormulaLeadingNameButLeavesTheRSSIUnquoted() {
        let csv = BLEAdvertisementLogExport.csv([record(name: "=1+1", rssi: -61, at: Date(timeIntervalSince1970: 1_800_000_000))], notKept: 0)
        let lines = csv.components(separatedBy: "\r\n").filter { !$0.isEmpty }
        #expect(lines.count == 2)
        // The company column ("Apple, Inc.") is quoted and holds a comma, so match the delimited cells, not a split.
        #expect(lines[1].contains(",'=1+1,"))
        #expect(!lines[1].contains(",=1+1,"))
        #expect(lines[1].contains(",-61,"))
        #expect(!lines[1].contains("'-61"))
    }

    @Test func jsonCarriesLabelAndRecords() throws {
        let data = try BLEAdvertisementLogExport.json(twoRecords, notKept: 210)
        let object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(object["label"] as? String == BLEAdvertisementLogExport.label)
        #expect(object["notKept"] as? Int == 210)
        let records = try #require(object["records"] as? [[String: Any]])
        #expect(records.count == 2)
        #expect(records[0]["identifier"] == nil)
        let at = try #require(records[0]["at"] as? String)
        #expect(at.contains(".250"))
    }

    private func fullRecord() -> BLEAdvertisementRecord {
        let fields = BLEAdvertisementFields(localName: "LE-X1", serviceData: ["FCD2": Data([0x40, 0x01, 0x5D])], txPower: 4, isConnectable: true, cachedName: "=SUM(1)",
                                            solicitedServiceUUIDs: ["7905F431-B5CE-4E99-A40F-4B1E122D00D0"], overflowServiceUUIDs: ["1812"])
        return BLEAdvertisementRecord(sighting: BLESighting(identifier: UUID(), fields: fields, rssi: -61, at: Date()), parsed: parser.parse(fields), peripheralID: UUID())
    }

    @Test func newColumnsFollowTheOldOnes() {
        let first = "time,peripheral,name,company_id,company,service_uuids,rssi_dbm,tx_power,connectable,manufacturer_data_hex,service_data_hex"
        #expect(BLEAdvertisementLogExport.csvHeader == first + ",local_name,cached_name,solicited_uuids,overflow_uuids,frames_not_kept")
        let csv = BLEAdvertisementLogExport.csv([fullRecord()], notKept: 210)
        #expect(csv.contains(",LE-X1,'=SUM(1),7905F431-B5CE-4E99-A40F-4B1E122D00D0,1812,210\r\n"))
    }

    @Test func aLogRowShowsEverythingTheFrameHeld() {
        let record = fullRecord()
        #expect(record.lines == ["Name saved by iOS: =SUM(1)", "TX power 4 dBm, connectable", "Asks for 7905F431-B5CE-4E99-A40F-4B1E122D00D0", "Overflow services 1812"])
        #expect(record.dataLines == ["FCD2: 40 01 5D"])
        #expect(self.record(name: nil, rssi: -60, at: Date()).dataLines == ["Manufacturer data: 4C 00 10 05"])
    }

    @Test func labelNeverSaysCapture() {
        #expect(BLEAdvertisementLogExport.label == "Advertisement log, not a link-layer capture")
    }

    @Test func purgeRemovesOnlyStaleExports() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ble-purge-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        for name in ["mDNSShark-ble-advertisements-2026-11-08-070000.json", "mDNSShark-ble-advertisements-2026-11-08-070001.csv", "capture.pcap"] {
            try Data("x".utf8).write(to: dir.appendingPathComponent(name))
        }
        #expect(BLEAdvertisementLogExport.purgeStaleExports(in: dir) == 2)
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path) == ["capture.pcap"])
        #expect(BLEAdvertisementLogExport.writeOptions.contains(.completeFileProtection))
        #expect(BLEAdvertisementLogExport.writeOptions.contains(.atomic))
    }

    @Test func fileStemFormat() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        let date = try! #require(calendar.date(from: DateComponents(year: 2026, month: 11, day: 8, hour: 9, minute: 5, second: 7)))
        #expect(BLEAdvertisementLogExport.fileStem(now: date) == "mDNSShark-ble-advertisements-2026-11-08-090507")
    }
}
