import XCTest
@testable import DeviceFingerprint

final class BLEAdvertisementParserTests: XCTestCase {
    let parser = BLEAdvertisementParser(companies: BLECompanyTable(text: "76\tApple, Inc.\n6\tMicrosoft"), services: BLEServiceNameTable(text: "180A\tDevice Information\n180F\tBattery\n1812\tHuman Interface Device"))
    func test_appleProximityPairingIsEarbudsWithHint() {
        let p = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00, 0x07, 0x04, 0x01, 0x0E, 0x20, 0x55])))
        XCTAssertEqual(p.companyName, "Apple, Inc."); XCTAssertEqual(p.kind, .earbuds); XCTAssertEqual(p.continuityModelHint, "AirPods Pro (1st generation)")
    }
    func test_hidServiceIsInputDeviceAndNamesServices() {
        let p = parser.parse(BLEAdvertisementFields(localName: "Keyboard", serviceUUIDs: ["00001812-0000-1000-8000-00805F9B34FB", "180f", "180F"]))
        XCTAssertEqual(p.serviceUUIDs, ["180F", "1812"]); XCTAssertEqual(p.serviceNames["1812"], "Human Interface Device"); XCTAssertEqual(p.kind, .inputDevice)
        XCTAssertEqual(p.kindReason, "Advertises the Human Interface Device service")
    }
    func test_matterServiceDataWinsOverEverything() {
        let p = parser.parse(BLEAdvertisementFields(serviceUUIDs: ["FFF6"], serviceData: ["FFF6": Data([0x00, 0x34, 0x02, 0xF1, 0xFF, 0x01, 0x80, 0x00])]))
        XCTAssertEqual(p.kind, .smartHome); XCTAssertEqual(p.matter?.vendorID, 0xFFF1)
    }
    func test_unknownStaysUnknownWithNoReason() {
        let p = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x99, 0x09, 0x01])))
        XCTAssertEqual(p.kind, .unknown); XCTAssertNil(p.kindReason); XCTAssertNil(p.companyName); XCTAssertEqual(p.companyID, 0x0999)
    }
    func test_cachedNameIsUsedOnlyWhenNothingIsAdvertised() {
        XCTAssertEqual(parser.parse(BLEAdvertisementFields(cachedName: "Alex\u{2019}s Watch")).displayName, "Alex\u{2019}s Watch")
        XCTAssertEqual(parser.parse(BLEAdvertisementFields(localName: "Live", cachedName: "Old")).displayName, "Live")
        XCTAssertNil(parser.parse(BLEAdvertisementFields(cachedName: "\u{202E}  ")).displayName)
    }
    func test_aHardwareAddressAndAHomeKitIDAreToldApart() {
        let shelly = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0xA9, 0x0B, 0x0A, 0x30, 0x53, 0x00, 0x5E, 0x00, 0x00])))
        XCTAssertEqual(shelly.frameIdentities, [BLEFrameIdentity(kind: .hardwareAddress, value: "00:00:5E:00:53:30")]); XCTAssertEqual(shelly.stableAddress, "00:00:5E:00:53:30")
        let homeKit: [UInt8] = [0x4C, 0x00, 0x06, 0x31, 0x01, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0x6F, 0x0A, 0x00, 0x01, 0x00, 0x01, 0x02]
        XCTAssertEqual(parser.parse(BLEAdvertisementFields(manufacturerData: Data(homeKit))).frameIdentities, [BLEFrameIdentity(kind: .homeKitID, value: "1A:2B:3C:4D:5E:6F")])
        // A later frame without the address does not take it away.
        var heard = BLEHeardElements()
        heard.add(BLEAdvertisementFields(serviceData: ["FE95": Data([0x50, 0x50, 0xAA, 0x01, 0x07, 0x30, 0x53, 0, 0x5E, 0, 0, 0x04, 0x10, 2, 50, 0])]), at: Date(timeIntervalSince1970: 1))
        heard.add(BLEAdvertisementFields(serviceData: ["FE95": Data([0x40, 0x50, 0xAA, 0x01, 0x07, 0x06, 0x10, 2, 50, 0])]), at: Date(timeIntervalSince1970: 2))
        XCTAssertEqual(parser.parse(heard).frameIdentities.map(\.value), ["00:00:5E:00:53:30"])
    }
    func test_everyNameIsKept() {
        let names = parser.parse(BLEAdvertisementFields(localName: "LE-X1", cachedName: "Sam's headphones")).names
        XCTAssertEqual(names, BLENames(advertised: "LE-X1", cached: "Sam's headphones")); XCTAssertEqual(names.shown, "LE-X1")
    }
    func test_overflowAndSolicitedServicesAreKeptButSetNoKind() {
        let continuity = "D0611E78-BBB4-4591-A5F8-487910AE4366", ancs = "7905F431-B5CE-4E99-A40F-4B1E122D00D0"
        let p = parser.parse(BLEAdvertisementFields(solicitedServiceUUIDs: [ancs], overflowServiceUUIDs: [continuity, "1812"]))
        XCTAssertEqual(p.overflow, ["1812", continuity]); XCTAssertEqual(p.solicited, [ancs]); XCTAssertEqual(p.serviceUUIDs, []); XCTAssertEqual(p.kind, .unknown)
        XCTAssertEqual(p.serviceNames["1812"], "Human Interface Device")
    }
    func test_displayNameIsSanitized() { XCTAssertEqual(parser.parse(BLEAdvertisementFields(localName: "\u{202E}Tile")).displayName, "Tile") }
    func test_tileServicesAreTrackers() {
        for uuid in ["FEED", "FEEC", "0000FEEC-0000-1000-8000-00805F9B34FB"] {
            let p = parser.parse(BLEAdvertisementFields(serviceUUIDs: [uuid]))
            XCTAssertEqual(p.kind, .tracker, uuid); XCTAssertEqual(p.kindReason, "Advertises the Tile tracker service", uuid)
        }
    }
    func test_sigHealthAndAudioServicesAreTyped() {
        for (uuid, kind, name) in [("1808", BLEKind.health, "Glucose"), ("181F", .health, "Continuous Glucose Monitoring"), ("1854", .health, "Hearing Access"),
                                   ("184E", .audio, "Audio Stream Control"), ("1850", .audio, "Published Audio Capabilities")] {
            let p = parser.parse(BLEAdvertisementFields(serviceUUIDs: [uuid]))
            XCTAssertEqual(p.kind, kind, uuid); XCTAssertEqual(p.kindReason, "Advertises the \(name) service", uuid)
        }
    }
    func test_appleFindMyIsFindMyNotTracker() {
        let p = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00, 0x12, 0x02, 0x00, 0x00])))
        XCTAssertEqual(p.kind, .findMy); XCTAssertEqual(p.kindReason, "Sends an Apple Find My message; its status byte suggests an Apple device (inferred)")
        XCTAssertFalse(BLEKind.findMy.offersDeviceInfoRead); XCTAssertFalse(BLEKind.tracker.offersDeviceInfoRead); XCTAssertTrue(BLEKind.phone.offersDeviceInfoRead)
    }
    func test_companyAloneNeverSetsAKind() {
        let garmin = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x87, 0x00, 0x01])))
        XCTAssertEqual(garmin.kind, .unknown); XCTAssertNil(garmin.kindReason); XCTAssertEqual(garmin.companyID, 135)
        let apple = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00, 0x10, 0x02, 0xAA, 0xBB, 0x0C, 0x01, 0x00])))
        XCTAssertEqual(apple.kind, .unknown); XCTAssertNil(apple.kindReason); XCTAssertEqual(apple.companyName, "Apple, Inc.")
        XCTAssertEqual(apple.continuity.compactMap(\.type), [.nearbyInfo, .handoff])
        XCTAssertEqual(parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00, 0x09, 0x01, 0x00]))).kind, .unknown)
    }
    func test_pairingBeaconsKeepTheirDataButNoKind() {
        let fastPair = parser.parse(BLEAdvertisementFields(serviceUUIDs: ["FE2C"], serviceData: ["FE2C": Data([0x2C, 0xFE, 0x01])]))
        XCTAssertEqual(fastPair.kind, .unknown); XCTAssertEqual(fastPair.kindReason, "Advertises a service registered to Google"); XCTAssertEqual(fastPair.fastPair?.modelID, 0x2CFE01)
        let swiftPair = parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x06, 0x00, 0x03, 0x00, 0x80] + Array("Surface Keyboard".utf8))))
        XCTAssertEqual(swiftPair.kind, .unknown); XCTAssertEqual(swiftPair.displayName, "Surface Keyboard"); XCTAssertEqual(swiftPair.companyName, "Microsoft")
    }
    func test_findHubFrameIsATrackerAndEddystoneIsABeacon() {
        let eid = [UInt8](repeating: 0xAB, count: 20)
        for type in [UInt8(0x40), 0x41] {
            let p = parser.parse(BLEAdvertisementFields(serviceUUIDs: ["FEAA"], serviceData: ["FEAA": Data([type] + eid + [0x00])]))
            XCTAssertEqual(p.kind, .tracker); XCTAssertEqual(p.kindReason, "Sends a Google Find Hub frame")
        }
        let url = parser.parse(BLEAdvertisementFields(serviceData: ["FEAA": Data([0x10, 0xEE, 0x01, 0x61, 0x00])]))
        XCTAssertEqual(url.kind, .beacon); XCTAssertEqual(url.kindReason, "Sends an Eddystone frame")
        XCTAssertEqual(parser.parse(BLEAdvertisementFields(serviceData: ["FEAA": Data([0x50, 0x00])])).kind, .unknown)
    }
    func test_serviceDataKeysCountAsServicesButTheListStaysLiteral() {
        let p = parser.parse(BLEAdvertisementFields(serviceData: ["0000180D-0000-1000-8000-00805F9B34FB": Data([0x00, 0x48])]))
        XCTAssertEqual(p.kind, .health); XCTAssertEqual(p.kindReason, "Advertises the Heart Rate service"); XCTAssertEqual(p.serviceUUIDs, [])
        XCTAssertEqual(parser.parse(BLEAdvertisementFields(serviceData: ["FEED": Data([0x01])])).kind, .tracker)
    }
    func test_everyKindHasLabelAndSymbol() { for k in BLEKind.allCases { XCTAssertFalse(k.label.isEmpty); XCTAssertFalse(k.symbol.isEmpty) } }
}
