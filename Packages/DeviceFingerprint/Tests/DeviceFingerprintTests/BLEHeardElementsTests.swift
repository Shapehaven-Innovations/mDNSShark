import XCTest
@testable import DeviceFingerprint

final class BLEHeardElementsTests: XCTestCase {
    private let parser = BLEAdvertisementParser()
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private func heard(_ frames: BLEAdvertisementFields...) -> BLEHeardElements { heard(frames) }
    private func heard(_ frames: [BLEAdvertisementFields]) -> BLEHeardElements {
        var heard = BLEHeardElements()
        for (index, frame) in frames.enumerated() { heard.add(frame, at: t0 + Double(index)) }
        return heard
    }
    private func apple(_ bytes: [UInt8]) -> BLEAdvertisementFields { BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00] + bytes)) }
    private func data(_ uuid: String, _ bytes: [UInt8]) -> BLEAdvertisementFields { BLEAdvertisementFields(serviceData: [uuid: Data(bytes)]) }
    private let handoff: [UInt8] = [0x0C, 0x0E] + (1...14)
    private let nearby: [UInt8] = [0x10, 0x05, 0x07, 0x1C, 0xAA, 0xBB, 0xCC]
    private let homeKit: [UInt8] = [0x06, 0x31, 0x01, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x0A, 0x00, 0x01, 0x00, 0x01, 0x02, 0x11, 0x22, 0x33, 0x44]

    func testAFrameWithoutAnElementKeepsIt() {
        let fields = heard(BLEAdvertisementFields(serviceUUIDs: ["180F"]), BLEAdvertisementFields(txPower: 4)).fields
        XCTAssertEqual(fields.serviceUUIDs, ["180F"])
        XCTAssertEqual(fields.txPower, 4)
    }

    func testEveryFieldComesBack() {
        let frame = BLEAdvertisementFields(localName: "A", manufacturerData: Data([0x99, 0x09, 1]), serviceUUIDs: ["180A", "180F"], serviceData: ["FE95": Data([1])], txPower: -4,
                                           isConnectable: false, cachedName: "B", solicitedServiceUUIDs: ["1805"], overflowServiceUUIDs: ["1812"])
        XCTAssertEqual(heard(frame).fields, frame)
        XCTAssertEqual(heard(BLEAdvertisementFields(manufacturerData: Data([0x4C]))).fields.manufacturerData, Data([0x4C]))
        XCTAssertEqual(heard(apple([])).fields.manufacturerData, Data([0x4C, 0x00]))
    }

    func testOnlyAChangeCounts() {
        var heard = BLEHeardElements()
        XCTAssertTrue(heard.add(BLEAdvertisementFields(txPower: 1), at: t0))
        XCTAssertFalse(heard.add(BLEAdvertisementFields(txPower: 1), at: t0 + 1))
        XCTAssertEqual(heard.elements[.txPower]?.changes, 0)
        XCTAssertEqual(heard.elements[.txPower]?.at, t0 + 1)
        XCTAssertEqual(heard.elements[.txPower]?.firstAt, t0)
        XCTAssertTrue(heard.add(BLEAdvertisementFields(txPower: 2), at: t0 + 2))
        XCTAssertTrue(heard.add(BLEAdvertisementFields(txPower: 1), at: t0 + 3))
        XCTAssertEqual(heard.elements[.txPower]?.changes, 2)
    }

    func testAppleMessagesAreHeldByType() {
        let all = heard(apple(handoff + [0x10, 0x05, 0x0B, 0x1C, 0xAA, 0xBB, 0xCC]), apple(nearby))
        let messages = parser.parse(all).continuity
        XCTAssertEqual(messages.filter { $0.type == .nearbyInfo }.map(\.payload.first), [0x07])
        XCTAssertEqual(messages.filter { $0.type == .handoff }.map(\.payload), [Data(1...14)])
        XCTAssertEqual(all.fields.manufacturerPayload?.prefix(3), Data([0x10, 0x05, 0x07]))
    }

    func testHomeKitComesLast() {
        for frames in [[apple(homeKit), apple(nearby)], [apple(nearby), apple(homeKit)]] {
            let parsed = parser.parse(heard(frames))
            XCTAssertEqual(parsed.continuity.map(\.type), [.nearbyInfo, .homeKit])
            XCTAssertEqual(parsed.homeKit?.deviceID, "A1:B2:C3:D4:E5:F6")
        }
    }

    func testBytesThatFormNoMessageStay() {
        // A cut HomeKit record must not take in what another frame sent.
        let all = heard(apple([0x06, 0x31, 0x01, 0xA1]), apple(nearby), apple(homeKit))
        XCTAssertEqual(all.elements[.manufacturer(company: 0x004C, type: nil)]?.value, Data([0x06, 0x31, 0x01, 0xA1]))
        XCTAssertEqual(parser.parse(all).homeKit?.deviceID, "A1:B2:C3:D4:E5:F6")
        XCTAssertEqual(heard(apple(nearby + [0x0C, 0x0E, 1])).fields.manufacturerPayload, Data(nearby + [0x0C, 0x0E, 1]))
    }

    func testEddystoneFramesThatAlternateAllStay() {
        let uid = data("FEAA", [0x00, 0xEE] + [UInt8](repeating: 0xAB, count: 16))
        let url = data("FEAA", [0x10, 0xEE, 0x01, 0x61, 0x07])
        let telemetry = data("FEAA", [0x20, 0x00, 0x0B, 0xB8, 0x15, 0x80, 0, 0, 0x03, 0xE8, 0, 0x0D, 0x2F, 0])
        let parsed = parser.parse(heard(uid, url, telemetry, uid, url, telemetry))
        XCTAssertEqual(parsed.eddystone.count, 3)
        XCTAssertEqual(parsed.kind, .beacon)
        let moved = parser.parse(heard(uid, url, telemetry, data("FEAA", [0x10, 0xEE, 0x01, 0x62, 0x07])))
        XCTAssertEqual(moved.eddystone.count, 3)
        XCTAssertEqual(moved.eddystone.first, .url("https://www.b.com", txPower: -18))
        let tracker = data("FEAA", [0x40] + [UInt8](repeating: 1, count: 20))
        XCTAssertEqual(parser.parse(heard(tracker, url)).kind, .tracker)
    }

    func testBTHomeAndXiaomiFramesAreHeldByTheirObjects() {
        let temperature = data("FCD2", [0x40, 0x02, 0xC4, 0x09]), firmware = data("FCD2", [0x40, 0xF1, 0x00, 0x01, 0x02, 0x04])
        XCTAssertEqual(heard(temperature, firmware, temperature, firmware).elements.count, 2)
        let next = heard(temperature, firmware, data("FCD2", [0x40, 0x02, 0xC5, 0x09]))
        XCTAssertEqual(next.elements[.serviceData("FCD2", shape: "02")]?.value, Data([0x40, 0x02, 0xC5, 0x09]))
        XCTAssertEqual(next.fields.otherServiceData, [BLEServiceDataItem(uuid: "FCD2", data: Data([0x40, 0xF1, 0x00, 0x01, 0x02, 0x04]))])
        XCTAssertEqual(BLESensorDecoder.btHomeShape([0x41, 1, 2]), "encrypted")
        XCTAssertEqual(BLESensorDecoder.btHomeShape([0x40, 0x53, 2, 65, 66, 0x01, 90, 0xEE, 1]), "53,01,EE")
        XCTAssertEqual(BLESensorDecoder.xiaomiShape([0x50, 0x50, 0xAA, 0x01, 0x07, 6, 5, 4, 3, 2, 1, 0x04, 0x10, 2, 50, 0]), "1004")
        XCTAssertNil(BLESensorDecoder.xiaomiShape([0x10, 0x50, 0xAA, 0x01, 0x07, 6, 5, 4, 3, 2, 1]))
        let fastPair = parser.parse(heard(data("FE2C", [0x2C, 0xFE, 0x01]), data("FE2C", [0x00, 0x00, 0x33, 0x50, 0x5A, 0x3C])))
        XCTAssertEqual(fastPair.fastPair?.modelID, 0x2CFE01)
        XCTAssertNotNil(fastPair.earbudBattery)
    }

    func testTheLimitIsCounted() {
        let many = BLEAdvertisementFields(serviceUUIDs: (0..<70).map { String(format: "%04X", 0xA000 + $0) })
        var all = heard(many)
        XCTAssertEqual(all.elements.count, 64)
        XCTAssertEqual(all.notKept, 6)
        // The same services again are not more values.
        XCTAssertFalse(all.add(many, at: t0 + 1))
        XCTAssertEqual(all.notKept, 6)
        // A new value replaces the oldest one, and never the name.
        var named = heard(BLEAdvertisementFields(localName: "Lamp"), many)
        XCTAssertTrue(named.add(BLEAdvertisementFields(serviceUUIDs: ["180F"]), at: t0 + 5))
        XCTAssertEqual(named.elements.count, 64)
        XCTAssertEqual(named.fields.localName, "Lamp")
        XCTAssertTrue(named.fields.serviceUUIDs.contains("180F"))
        XCTAssertEqual(named.notKept, 8)
    }

    func testTheCountOfDroppedValuesStopsAtItsLimit() {
        let many = BLEAdvertisementFields(serviceUUIDs: (0..<1_100).map { String(format: "%04X", 0xA000 + $0) })
        var all = heard(many)
        for second in 1...3 { all.add(many, at: t0 + Double(second)) }
        XCTAssertEqual(all.notKept, 1_000)
        all.merge(all)
        XCTAssertEqual(all.notKept, 1_000)
    }

    func testMergeTakesTheNewestOfEach() {
        var one = heard(BLEAdvertisementFields(localName: "Old", serviceUUIDs: ["180F"]))
        var two = BLEHeardElements()
        two.add(BLEAdvertisementFields(localName: "New", serviceUUIDs: ["1812"]), at: t0 + 9)
        one.merge(two)
        XCTAssertEqual(one.fields.localName, "New")
        XCTAssertEqual(one.fields.serviceUUIDs, ["180F", "1812"])
        XCTAssertEqual(one.elements[.localName], .init(value: Data("New".utf8), firstAt: t0, at: t0 + 9, changes: 1, order: "0"))
    }

    func testTheOrderOfTheFramesDoesNotMatter() {
        let frames = [BLEAdvertisementFields(serviceUUIDs: ["1812"]), BLEAdvertisementFields(txPower: 4), apple(nearby), BLEAdvertisementFields(manufacturerData: Data([0x75, 0x00, 1]))]
        var orders: [[Int]] = [[]]
        for _ in frames { orders = orders.flatMap { order in frames.indices.filter { !order.contains($0) }.map { order + [$0] } } }
        XCTAssertEqual(orders.count, 24)
        let results = orders.map { order in parser.parse(heard(order.map { frames[$0] })) }
        XCTAssertTrue(results.allSatisfy { $0.kind == .inputDevice && $0.hint == results[0].hint && Set($0.companies) == Set(results[0].companies) })
        XCTAssertEqual(results[0].companies.map(\.id).sorted(), [0x004C, 0x0075])
    }

    func testAChipMakerIsNamedOnlyWhenAlone() {
        let chip = BLEAdvertisementFields(manufacturerData: Data([0x59, 0x00, 1])), maker = BLEAdvertisementFields(manufacturerData: Data([0x75, 0x00, 1]))
        XCTAssertEqual(parser.parse(heard(chip)).companyID, 0x0059)
        let both = parser.parse(heard(chip, maker))
        XCTAssertEqual(both.companyID, 0x0075)
        XCTAssertEqual(both.companies.map(\.id), [0x0059, 0x0075])
    }

    func testAMacThatSentAFindMyFrameIsNoTracker() {
        XCTAssertEqual(parser.parse(heard(apple([0x12, 0x02, 0x00, 0x01]))).kind, .findMy)
        XCTAssertEqual(parser.parse(heard(apple([0x12, 0x02, 0x00, 0x01]), apple(nearby))).kind, .unknown)
        XCTAssertEqual(parser.parse(heard(apple([0x12, 0x02, 0x10, 0x01]), apple(nearby))).kind, .findMy)
    }

    func testASensorIsNamedWhicheverFrameCameLast() {
        let ruuvi = BLEAdvertisementFields(manufacturerData: Data([0x99, 0x04, 0x05, 0x12, 0xFC, 0x53, 0x94, 0xC3, 0x7C, 0, 4, 0xFF, 0xFC, 4, 0x0C, 0xAC, 0x36, 0x42, 0, 0xCD, 0, 0, 0x5E, 0, 0x53, 1]))
        let other = BLEAdvertisementFields(manufacturerData: Data([0x99, 0x04, 0x06, 1, 2]))
        for frames in [[ruuvi, other], [other, ruuvi]] { XCTAssertEqual(parser.parse(heard(frames)).hint?.label, "RuuviTag") }
    }
}
