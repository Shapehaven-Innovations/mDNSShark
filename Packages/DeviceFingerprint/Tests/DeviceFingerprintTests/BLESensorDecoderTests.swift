import XCTest
@testable import DeviceFingerprint

/// Frames come from each format's own documentation or test suite, except where a test says it was put together by hand.
final class BLESensorDecoderTests: XCTestCase {
    private func texts(_ r: BLESensorReading?) -> [String] { (r?.values ?? []).map { "\($0.label) \($0.text)" } }
    private func bytes(_ hex: String) -> [UInt8] { hex.split(separator: " ").map { UInt8($0, radix: 16)! } }

    func test_btHome() {
        XCTAssertEqual(texts(BLESensorDecoder.btHome(bytes("40 02 C4 09 03 BF 13"))), ["Temperature 25.00 °C", "Humidity 50.55%"])
        XCTAssertEqual(texts(BLESensorDecoder.btHome(bytes("44 00 09 01 5D 1A 01 3A 02"))), ["Battery 93%", "Door Open", "Button Double press"])
        XCTAssertEqual(texts(BLESensorDecoder.btHome(bytes("40 02 9C FF"))), ["Temperature -1.00 °C"])
    }
    func test_btHomeStopsAtUnknownAndTruncatedObjects() {
        XCTAssertEqual(texts(BLESensorDecoder.btHome(bytes("40 01 5D EE 02 C4 09"))), ["Battery 93%"])
        XCTAssertEqual(texts(BLESensorDecoder.btHome(bytes("40 01 5D 02 C4"))), ["Battery 93%"])
        XCTAssertEqual(texts(BLESensorDecoder.btHome(bytes("40 53 FF 41"))), [])
        XCTAssertNil(BLESensorDecoder.btHome(bytes("20 01 5D")))
        XCTAssertNil(BLESensorDecoder.btHome([]))
    }
    func test_btHomeEncryptedShowsNoValues() {
        let r = BLESensorDecoder.btHome(bytes("41 A4 72 66 C9 5F"))
        XCTAssertEqual(r?.isEncrypted, true); XCTAssertEqual(texts(r), [])
    }
    func test_switchBotOutdoorMeter() {
        let r = BLESensorDecoder.switchBot(bytes("77 00 64"), manufacturer: bytes("A1 B2 C3 D4 E5 F6 36 03 02 96 37 00"))
        XCTAssertEqual(r?.product, "SwitchBot Outdoor Meter"); XCTAssertEqual(r?.hardwareAddress, "A1:B2:C3:D4:E5:F6")
        XCTAssertEqual(texts(r), ["Temperature 22.2 °C", "Humidity 55%", "Battery 100%"])
    }
    func test_switchBotHandMadeFrames() {
        XCTAssertEqual(texts(BLESensorDecoder.switchBot(bytes("54 00 5A 05 03 2D"), manufacturer: [])), ["Temperature -3.5 °C", "Humidity 45%", "Battery 90%"])
        XCTAssertEqual(texts(BLESensorDecoder.switchBot(bytes("64 00 50 02 00 00 00 00 00"), manufacturer: [])), ["Door Open", "Battery 80%"])
        XCTAssertEqual(texts(BLESensorDecoder.switchBot(bytes("67 00 50"), manufacturer: [])), [])
        XCTAssertNil(BLESensorDecoder.switchBot(bytes("01 00 50"), manufacturer: []))
    }
    func test_xiaomiHandMadeFrames() {
        let climate = BLESensorDecoder.xiaomi(bytes("50 20 AA 01 07 F6 E5 D4 C3 B2 A1 0D 10 04 E6 00 A4 01"))
        XCTAssertEqual(climate?.hardwareAddress, "A1:B2:C3:D4:E5:F6"); XCTAssertEqual(texts(climate), ["Temperature 23.0 °C", "Humidity 42.0%"])
        XCTAssertEqual(texts(BLESensorDecoder.xiaomi(bytes("40 20 AA 01 07 0A 10 01 5D"))), ["Battery 93%"])
        let encrypted = BLESensorDecoder.xiaomi(bytes("58 50 5B 05 07 F6 E5 D4 C3 B2 A1 11 22 33 44"))
        XCTAssertEqual(encrypted?.isEncrypted, true); XCTAssertEqual(encrypted?.hardwareAddress, "A1:B2:C3:D4:E5:F6"); XCTAssertEqual(texts(encrypted), [])
        XCTAssertNil(BLESensorDecoder.xiaomi(bytes("40 10 AA 01 07 0A 10 01 5D")))
        XCTAssertNil(BLESensorDecoder.xiaomi(bytes("C0 20 AA 01 07")))
        XCTAssertNil(BLESensorDecoder.xiaomi(bytes("50 20 AA 01 07 F6")))
    }
    func test_ruuvi() {
        let r = BLESensorDecoder.ruuvi(bytes("05 12 FC 53 94 C3 7C 00 04 FF FC 04 0C AC 36 42 00 CD CB B8 33 4C 88 4F"))
        XCTAssertEqual(texts(r), ["Temperature 24.30 °C", "Humidity 53.49%", "Pressure 1000.44 hPa", "Battery voltage 2.977 V"])
        XCTAssertEqual(r?.hardwareAddress, "CB:B8:33:4C:88:4F")
        let none = BLESensorDecoder.ruuvi(bytes("05 80 00 FF FF FF FF 80 00 80 00 80 00 FF FF FF FF FF FF FF FF FF FF FF"))
        XCTAssertEqual(texts(none), []); XCTAssertNil(none?.hardwareAddress)
        XCTAssertNil(BLESensorDecoder.ruuvi(bytes("05 12 FC")))
    }
    func test_shellyHandMadeFrame() {
        let r = BLESensorDecoder.shelly(bytes("01 05 00 0B 05 10 0A F6 E5 D4 C3 B2 A1"))
        XCTAssertEqual(r?.hardwareAddress, "A1:B2:C3:D4:E5:F6"); XCTAssertEqual(texts(r), ["Model ID 0x1005"])
        XCTAssertNil(BLESensorDecoder.shelly(bytes("77 01"))); XCTAssertNil(BLESensorDecoder.shelly(bytes("0A F6")))
    }
    func test_govee() {
        XCTAssertEqual(texts(BLESensorDecoder.govee(bytes("00 E6 09 BC 12 64 02"), companyID: 0xEC88, name: "Govee_H5074_5FF4")), ["Temperature 25.34 °C", "Humidity 47.96%", "Battery 100%"])
        let trailer = Array("L\u{0}\u{2}\u{15}INTELLI_ROCKS_HWPu".utf8) + [0xF2, 0xFF, 0x0C]
        XCTAssertEqual(trailer.count, 25)
        let h5075 = BLESensorDecoder.govee(bytes("00 03 41 C2 64 00") + trailer, companyID: 0xEC88, name: "GVH5075_2762")
        XCTAssertEqual(h5075?.product, "Govee H5075"); XCTAssertEqual(texts(h5075), ["Temperature 21.3 °C", "Humidity 44.2%", "Battery 100%"])
        XCTAssertEqual(texts(BLESensorDecoder.govee(bytes("00 BC 00 04 3E 27"), companyID: 0xEC88, name: "GVH5075_0000")), ["Battery 62%"])
        XCTAssertEqual(texts(BLESensorDecoder.govee(bytes("EC 00 01 01 0A 0A A4 06 64"), companyID: 0x8801, name: "Govee_H5179_3CD5")), ["Temperature 25.70 °C", "Humidity 17.00%", "Battery 100%"])
        XCTAssertNil(BLESensorDecoder.govee(bytes("00 E6 09"), companyID: 0xEC88, name: "")); XCTAssertNil(BLESensorDecoder.govee(bytes("00 03 41 C2 64 00"), companyID: 0x004C, name: "GVH5075"))
    }
}
