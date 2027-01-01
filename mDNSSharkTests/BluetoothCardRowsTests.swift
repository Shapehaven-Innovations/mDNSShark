import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@Suite("Bluetooth card lines") struct BluetoothCardRowsTests {
    private let parser = BLEAdvertisementParser()
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let id = UUID()

    private func row(_ frames: [(TimeInterval, BLEAdvertisementFields)]) -> BLEPeripheral {
        var set = BLEPeripheralSet(parser: parser)
        for (at, fields) in frames { set.ingest(BLESighting(identifier: id, fields: fields, rssi: -60, at: t0 + at), parsed: parser.parse(fields)) }
        return set.peripherals[0]
    }
    private func values(_ label: String, _ p: BLEPeripheral, after: TimeInterval = 0) -> [String] {
        BluetoothCardRows.facts(p, now: t0 + after).filter { $0.label == label }.map(\.value)
    }
    private func time(_ at: TimeInterval) -> String { (t0 + at).formatted(date: .omitted, time: .standard) }

    @Test func everyDifferentNameHasItsLine() {
        let swiftPair = Data([0x06, 0x00, 0x03, 0x00, 0x80] + Array("Keyboard".utf8))
        let three = row([(0, BLEAdvertisementFields(localName: "LE-X1", manufacturerData: swiftPair, cachedName: "Sam's keys"))])
        #expect(BluetoothCardRows.facts(three, now: t0).prefix(3).map(\.value) == ["LE-X1", "Sam's keys", "Keyboard"])
        #expect(BluetoothCardRows.facts(three, now: t0).prefix(3).map(\.label) == ["Advertised name", "Name saved by iOS", "Swift Pair name"])
        let one = row([(0, BLEAdvertisementFields(localName: "Keyboard", manufacturerData: swiftPair, cachedName: "Keyboard"))])
        #expect(BluetoothCardRows.facts(one, now: t0).filter { $0.label.localizedCaseInsensitiveContains("name") }.map(\.value) == ["Keyboard"])
    }

    @Test func everyCompanyHasItsLine() {
        let p = row([(0, BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00, 1]))), (1, BLEAdvertisementFields(manufacturerData: Data([0x75, 0x00, 1])))])
        #expect(values("Advertised company", p) == ["Apple, Inc. (0x004C)", "Samsung Electronics Co. Ltd. (0x0075)"])
    }

    @Test func anOldValueSaysWhenItWasHeard() {
        let services = BLEAdvertisementFields(serviceUUIDs: ["180F"])
        let p = row([(0, services), (1, BLEAdvertisementFields(txPower: 4))])
        #expect(values("Services", p, after: 59) == ["Battery Service (180F)"])
        #expect(values("Services", p, after: 61) == ["Battery Service (180F), last heard \(time(0))"])
        #expect(values("TX power", p, after: 61) == ["4 dBm"])
        // The same frame again moves the time without a new parse.
        let again = row([(0, services), (1, BLEAdvertisementFields(txPower: 4)), (50, services)])
        #expect(again.parsed == p.parsed && values("Services", again, after: 61) == ["Battery Service (180F)"])
    }

    @Test func aDecodedLineAgesWithItsElement() {
        let url = BLEAdvertisementFields(serviceData: ["FEAA": Data([0x10, 0xEE, 0x01, 0x61, 0x07])])
        func group(_ p: BLEPeripheral) -> ReceivedDetails.Group<BLEDetail> {
            var p = p
            let source = BLEHeardElements.Key.serviceData("FEAA", shape: "10")
            p.parsed.details = [BLEDetail(frame: "Eddystone", label: "URL", value: "a", isMain: true, source: source)]
                + (0..<3).map { BLEDetail(frame: "Eddystone", label: "L\($0)", value: "b", source: source) }
            return BluetoothCardRows.groups(p.details, now: t0 + 61)[0]
        }
        let old = group(row([(0, url)]))
        #expect(old.main.map(\.value) == ["a, last heard \(time(0))"] && old.more.map(\.value) == Array(repeating: "b, last heard \(time(0))", count: 3))
        let fresh = group(row([(0, url), (30, url)]))
        #expect(fresh.main.map(\.value) == ["a"] && fresh.more.map(\.value) == ["b", "b", "b"])
    }

    @Test func rawDataCountsItsValues() {
        let frames = (0..<15).map { (TimeInterval($0), BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00, 0x10, 0x01, UInt8($0)]))) }
        let p = row(frames + [(15, BLEAdvertisementFields(serviceData: ["FEAA": Data([0x20, 0, 1]), "FCD2": Data([0x40, 0x01, 0x5D])]))])
        #expect(BluetoothCardRows.raw(p, now: t0 + 15) == [
            .init(label: "Manufacturer data 0x004C, type 0x10", value: "10 01 0E, latest of 15 values"),
            .init(label: "Service data FCD2", value: "40 01 5D"),
            .init(label: "Service data FEAA, 0x20", value: "20 00 01")
        ])
    }

    @Test func whatTheLimitDroppedIsSaid() {
        let many = row([(0, BLEAdvertisementFields(serviceUUIDs: (0..<67).map { String(format: "%04X", 0xA000 + $0) }))])
        #expect(values(DeviceFact.notKept, many) == ["3 older values"])
        let more = BLEAdvertisementFields(serviceUUIDs: (0..<1_100).map { String(format: "%04X", 0xA000 + $0) })
        #expect(values(DeviceFact.notKept, row([(0, more), (1, more)])) == ["1,000 or more older values"])
        #expect(values(DeviceFact.notKept, row([(0, BLEAdvertisementFields())])).isEmpty)
    }

    @Test func framesFoldLikeOtherReceivedValues() {
        func details(_ others: Int) -> [BLEDetail] {
            [BLEDetail(frame: "Apple Nearby Info", label: "Action", value: "x", isMain: true)] + (0..<others).map { BLEDetail(frame: "Apple Nearby Info", label: "F\($0)", value: "y") }
        }
        let folded = BluetoothCardRows.groups(details(3), now: t0)[0]
        #expect(folded.title == "Apple Nearby Info" && folded.moreTitle == "Apple Nearby Info: 3 more" && folded.main.count == 1)
        let one = BluetoothCardRows.groups(details(1), now: t0)[0]
        #expect(one.more.isEmpty && one.main.count == 2)
        let all = details(3) + [BLEDetail(frame: "Other", label: "Long", value: String(repeating: "a", count: 600)), BLEDetail(frame: "Other", label: "S", value: "s")]
        let shown = BluetoothCardRows.groups(all, now: t0).flatMap { $0.main + $0.more }
        #expect(shown.count == all.count && Set(shown) == Set(all))
    }

    @Test func theRouteIDIsShownAsItIs() {
        func details(_ uid: String) -> [BLEDetail] {
            var set = BLEPeripheralSet(parser: parser)
            _ = set.setSystemConnections([SystemConnection(kind: .audio, name: "JBL Flip 5", uid: uid, portType: "A2DP")], at: t0)
            return BluetoothCardRows.systemDetails(set.peripherals[0]) { _ in "Acme" }
        }
        let withAddress = details("00:21:3C:65:41:CE-tacl")
        #expect(withAddress.map(\.label) == ["Profile", "Route ID", "Maker of the route address"] && withAddress[1].value == "00:21:3C:65:41:CE-tacl")
        #expect(withAddress[2].basis == .observed && withAddress[2].raw == "00 21 3C 65 41 CE" && withAddress[2].value == "Acme, the route ID is not documented as an address")
        #expect(details("Speaker-7").map(\.label) == ["Profile", "Route ID"])
    }

    @Test func aConnectionSaysWhenItWasChecked() {
        var set = BLEPeripheralSet(parser: parser)
        var fields = BLEAdvertisementFields(cachedName: "Band 5")
        fields.connectedServiceUUIDs = ["180D"]
        set.ingest(BLESighting(identifier: id, fields: fields, rssi: BLESighting.noReading, at: t0, isConnected: true), parsed: parser.parse(fields))
        #expect(BluetoothCardView.identifiersText(set.peripherals[0]).hasSuffix(", connected, not heard"))
        #expect(values("Connection", set.peripherals[0]) == ["Connected to this iPhone\nChecked \(time(0))"])
        #expect(values("Services on the connected device", set.peripherals[0]) == ["Heart Rate (180D)"] && values("Services", set.peripherals[0]).isEmpty)
    }
}
