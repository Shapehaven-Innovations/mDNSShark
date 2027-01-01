import Foundation
import XCTest
@testable import DeviceFingerprint

final class BLEServiceNameTableTests: XCTestCase {
    func test_shortFormCollapsesBaseUUID() { XCTAssertEqual(BLEServiceNameTable.shortForm("0000180a-0000-1000-8000-00805f9b34fb"), "180A") }
    func test_shortFormKeepsVendorUUID() { XCTAssertEqual(BLEServiceNameTable.shortForm("6e400001-b5a3-f393-e0a9-e50e24dcca9e"), "6E400001-B5A3-F393-E0A9-E50E24DCCA9E") }
    func test_bundledNamesDeviceInformationBatteryFastPairEddystone() {
        let t = BLEServiceNameTable.bundled
        XCTAssertEqual(t.name(forUUID: "180A"), "Device Information"); XCTAssertEqual(t.name(forUUID: "180f"), "Battery Service")
        XCTAssertNotNil(t.name(forUUID: "FE2C")); XCTAssertNotNil(t.name(forUUID: "FEAA"))
    }
    /// The list goes to CoreBluetooth, which raises an exception for a malformed UUID.
    func test_everyBundledUUIDIsWellFormed() {
        let uuids = BLEServiceNameTable.bundled.uuids
        XCTAssertGreaterThan(uuids.count, 100)
        for uuid in uuids { XCTAssertTrue(uuid.count == 4 ? UInt16(uuid, radix: 16) != nil : UUID(uuidString: uuid) != nil, uuid) }
    }
    func test_aServiceOfAConnectedDeviceSetsTheKind() {
        var fields = BLEAdvertisementFields(cachedName: "Band 5")
        fields.connectedServiceUUIDs = ["180D"]
        let p = BLEAdvertisementParser().parse(fields)
        XCTAssertEqual(p.kind, .health); XCTAssertEqual(p.kindReason, "Offers the Heart Rate service"); XCTAssertEqual(p.serviceUUIDs, []); XCTAssertEqual(p.connectedServices, ["180D"])
        XCTAssertEqual(BLEHeardElements.elements(of: fields).count, 2)
    }
}
