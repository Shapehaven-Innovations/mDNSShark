import XCTest
@testable import DeviceFingerprint

/// Frames put together by hand from the published layouts.
final class EarbudBatteryTests: XCTestCase {
    func test_fastPairBatteryAfterTheAccountKeyFilter() {
        let frame = Data([0x00, 0x40, 0x11, 0x22, 0x33, 0x44, 0x21, 0xAA, 0xBB, 0x33, 0x50, 0xDA, 0x7F])
        // The salt field 0x21 says length 2, type 1, so it is stepped over.
        XCTAssertEqual(EarbudBattery.fastPair(serviceData: frame)?.text, "Left 80%, right 90% (charging)")
        XCTAssertNil(EarbudBattery.fastPair(serviceData: Data([0x2C, 0xFE, 0x01])))
        XCTAssertNil(EarbudBattery.fastPair(serviceData: Data([0x00, 0x40, 0x11, 0x22, 0x33, 0x44, 0x11, 0xAA])))
        XCTAssertNil(EarbudBattery.fastPair(serviceData: Data([0x00, 0x40, 0x11, 0x22, 0x33, 0x44, 0x33, 0x50])))
        XCTAssertNil(EarbudBattery.fastPair(serviceData: Data([0x00, 0x00, 0x33, 0x7F, 0x7F, 0x7F])))
    }
    func test_oneKnownBudNamesNoSide() {
        XCTAssertEqual(EarbudBattery.fastPair(serviceData: Data([0x00, 0x00, 0x33, 0x7F, 0x50, 0x3C]))?.text, "80%, case 60%")
    }
    func test_appleProximity() {
        XCTAssertEqual(EarbudBattery.appleProximity(Data([0x01, 0x0E, 0x20, 0x55, 0x89, 0x06, 0x00]))?.text, "80% and 90%, case 60%")
        XCTAssertEqual(EarbudBattery.appleProximity(Data([0x01, 0x0E, 0x20, 0x55, 0xFF, 0x0A]))?.text, "Case 100%")
        XCTAssertNil(EarbudBattery.appleProximity(Data([0x01, 0x0E, 0x20, 0x55, 0xFF, 0x0F])))
        XCTAssertNil(EarbudBattery.appleProximity(Data([0x01, 0x0E, 0x20])))
    }
    func test_parserCarriesSensorBatteryAndStableAddress() {
        let parser = BLEAdvertisementParser()
        let ruuvi = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x99, 0x04, 0x05, 0x12, 0xFC, 0x53, 0x94, 0xC3, 0x7C, 0, 4, 0xFF, 0xFC, 4, 0x0C, 0xAC, 0x36, 0x42, 0, 0xCD, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F])))
        XCTAssertEqual(ruuvi.stableAddress, "CB:B8:33:4C:88:4F"); XCTAssertEqual(ruuvi.hint?.label, "RuuviTag"); XCTAssertEqual(ruuvi.kind, .smartHome)
        let homeKit = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00, 0x06, 0x0E, 0x31, 0x01, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x0A, 0x00, 0x01, 0x00, 0x01, 0x02])))
        XCTAssertEqual(homeKit.stableAddress, "A1:B2:C3:D4:E5:F6"); XCTAssertEqual(homeKit.kind, .smartHome)
        let buds = parser.parse(BLEAdvertisementFields(serviceData: ["FE2C": Data([0x00, 0x00, 0x33, 0x50, 0x5A, 0x3C])]))
        XCTAssertEqual(buds.earbudBattery?.text, "Left 80%, right 90%, case 60%"); XCTAssertEqual(buds.hint?.label, "Fast Pair device")
        let bose = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x9E, 0x00, 0x01]), serviceData: ["FE2C": Data([0x00, 0x00, 0x33, 0x50, 0x5A, 0x3C])]))
        XCTAssertNil(bose.hint); XCTAssertNotNil(bose.earbudBattery)
        let xiaomi = parser.parse(BLEAdvertisementFields(serviceData: ["FE95": Data([0x40, 0x20, 0xAA, 0x01, 0x07, 0x0A, 0x10, 0x01, 0x5D])]))
        XCTAssertEqual(xiaomi.sensor?.values, [.init("Battery", "93%")]); XCTAssertTrue(xiaomi.hint?.label.hasPrefix("Xiaomi") == true)
    }

    func testReadingsMergeByLabel() {
        let old = BLESensorReading(format: "X", values: [.init("Temperature", "1.0 °C"), .init("Humidity", "40%"), .init("Button", "Press")], hardwareAddress: "A")
        let new = BLESensorReading(format: "X", values: [.init("Humidity", "41%"), .init("Door", "Open")])
        let merged = new.merged(over: old)
        XCTAssertEqual(merged.values.map(\.text), ["1.0 °C", "41%", "Open"])
        XCTAssertEqual(merged.hardwareAddress, "A")
        XCTAssertEqual(merged.summary, ["1.0 °C", "41%"])
        XCTAssertEqual(BLESensorReading(format: "X", values: [.init("Battery", "9%"), .init("Door", "Open")]).summary, ["Door: Open"])
        XCTAssertEqual(BLESensorReading(format: "X", isEncrypted: true).merged(over: old).values, [])
    }
}
