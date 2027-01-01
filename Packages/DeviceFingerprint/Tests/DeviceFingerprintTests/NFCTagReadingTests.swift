import XCTest
@testable import DeviceFingerprint

/// Records put together by hand from the published layouts.
final class NFCTagReadingTests: XCTestCase {
    private func record(_ format: UInt8, _ type: String, _ payload: [UInt8]) -> NFCRecord {
        NFCRecord(format: format, type: Data(type.utf8), payload: Data(payload))
    }
    private func uri(_ code: UInt8, _ rest: String) -> NFCRecord { record(1, "U", [code] + Array(rest.utf8)) }
    private func field(_ type: Int, _ value: [UInt8]) -> [UInt8] { [UInt8(type >> 8), UInt8(type & 0xFF), UInt8(value.count >> 8), UInt8(value.count & 0xFF)] + value }
    private func wifi(_ fields: [[UInt8]]) -> NFCRecord { record(2, "application/vnd.wfa.wsc", field(0x100E, fields.flatMap { $0 })) }

    func testAddresses() {
        XCTAssertEqual(uri(0x04, "example.com/setup").lines, [.init("Web address", "https://example.com/setup")])
        XCTAssertEqual(uri(0x01, "example.com").lines, [.init("Web address", "http://www.example.com")])
        XCTAssertEqual(uri(0x05, "+15550100").lines, [.init("URI", "tel:+15550100")])
        XCTAssertEqual(uri(0x23, "x").lines, [.init("URI", "urn:nfc:x")])
        XCTAssertEqual(uri(0x24, "x").lines, [.init("URI", "x")])
        XCTAssertEqual(uri(0x00, "MT:Y.K9042C00KA0648G00").lines, [.init("Matter setup code", "MT:Y.K9042C00KA0648G00")])
        XCTAssertEqual(uri(0x00, "X-HM:0023ISYWY").lines.first?.label, "HomeKit setup code")
        XCTAssertEqual(record(3, "https://example.com", []).lines, [.init("Web address", "https://example.com")])
        XCTAssertEqual(record(1, "U", []).lines, [])
    }

    func testText() {
        XCTAssertEqual(record(1, "T", [0x02, 0x65, 0x6E, 0x48, 0x69]).lines, [.init("Text", "Hi"), .init("Language", "en")])
        XCTAssertEqual(record(1, "T", [0x82, 0x65, 0x6E, 0x00, 0x48, 0x00, 0x69]).lines.first?.value, "Hi")
        XCTAssertEqual(record(1, "T", [0x82, 0x65, 0x6E, 0xFF, 0xFE, 0x48, 0x00, 0x69, 0x00]).lines.first?.value, "Hi")
        XCTAssertEqual(record(1, "T", [0x3F, 0x65]).lines, [])
        XCTAssertEqual(record(1, "T", []).lines, [])
    }

    func testWiFiInAnyOrder() {
        let tag = wifi([field(0x1027, Array("example-pass-1".utf8)), field(0x1020, [0x00, 0x00, 0x5E, 0x00, 0x53, 0x30]), field(0x100F, [0x00, 0x0C]),
                        field(0x1003, [0x00, 0x22]), field(0x1045, Array("Example Guest".utf8))])
        XCTAssertEqual(tag.lines, [.init("Wi-Fi network", "Example Guest"), .init("Password", "example-pass-1"), .init("Authentication", "WPA Personal, WPA2 Personal"),
                                   .init("Encryption", "TKIP, AES"), .init("MAC address", "00:00:5E:00:53:30")])
        XCTAssertEqual(tag.addresses, ["00:00:5E:00:53:30"])
        let open = wifi([field(0x1045, Array("Cafe".utf8)), field(0x1003, [0x00, 0x01]), field(0x100F, [0x01, 0x00]), field(0x1027, [])])
        XCTAssertEqual(open.lines, [.init("Wi-Fi network", "Cafe"), .init("Authentication", "Open"), .init("Encryption", "0x0100")])
    }

    func testBluetooth() {
        let classic = record(2, "application/vnd.bluetooth.ep.oob", [0x0F, 0x00, 0x06, 0xC4, 0x51, 0x78, 0x0C, 0x00, 0x06, 0x09, 0x53, 0x6F, 0x75, 0x6E, 0x64])
        XCTAssertEqual(classic.lines, [.init("Bluetooth device", "Sound"), .init("Bluetooth address", "00:0C:78:51:C4:06")])
        XCTAssertEqual(classic.addresses, ["00:0C:78:51:C4:06"])
        let le: [UInt8] = [0x08, 0x1B, 0x06, 0xC4, 0x51, 0x78, 0x0C, 0x00]
        let open = record(2, "application/vnd.bluetooth.le.oob", le + [0x00, 0x02, 0x1C, 0x00])
        XCTAssertEqual(open.lines, [.init("Bluetooth LE address", "00:0C:78:51:C4:06"), .init("LE address type", "Public")])
        XCTAssertEqual(open.addresses.count, 1)
        XCTAssertEqual(record(2, "application/vnd.bluetooth.le.oob", le + [0x01]).addresses, [])
        XCTAssertEqual(record(2, "application/vnd.bluetooth.ep.oob", [0x08, 0x00, 0x06]).lines, [])
        // A random LE address beside the classic one does not hide it.
        let both = record(2, "application/vnd.bluetooth.ep.oob", [0x10, 0x00, 0x06, 0xC4, 0x51, 0x78, 0x0C, 0x00, 0x08, 0x1B, 1, 2, 3, 4, 5, 0xC6, 0x01])
        XCTAssertEqual(both.lines.map(\.value), ["00:0C:78:51:C4:06", "C6:05:04:03:02:01", "Random"])
        XCTAssertEqual(both.addresses, ["00:0C:78:51:C4:06"])
    }

    func testOtherRecordsKeepTheirType() {
        let package = record(4, "android.com:pkg", Array("com.example".utf8))
        XCTAssertEqual(package.typeText, "urn:nfc:ext:android.com:pkg")
        XCTAssertEqual(package.lines, [.init("Text", "com.example")])
        XCTAssertEqual(record(2, "application/x", [0x00, 0xFF]).lines, [])
        XCTAssertEqual(record(0, "", []).typeText, "Empty")
    }

    /// Every cut of a valid record, and every length byte set too high.
    func testDamagedRecordsNeverCrash() {
        let whole = [wifi([field(0x1045, [0x41]), field(0x1020, [1, 2, 3, 4, 5, 6])]), record(1, "T", [0x02, 0x65, 0x6E, 0x48]), uri(4, "a"),
                     record(2, "application/vnd.bluetooth.ep.oob", [0x0B, 0, 1, 2, 3, 4, 5, 6, 0x02, 0x09, 0x41]),
                     record(2, "application/vnd.bluetooth.le.oob", [0x08, 0x1B, 1, 2, 3, 4, 5, 6, 0])]
        for record in whole {
            for index in record.payload.indices {
                _ = NFCRecord(format: record.format, type: record.type, payload: record.payload.prefix(index)).lines
                _ = NFCRecord(format: record.format, type: record.type, payload: record.payload.suffix(from: index)).lines
                for value: UInt8 in [0x00, 0xFF] {
                    var changed = record
                    changed.payload[index] = value
                    _ = changed.lines
                }
            }
        }
    }

    private func tag(_ id: [UInt8], maker: Int? = nil, label: String = "ID") -> [String: String] {
        let lines = NFCTagReading(type: "MIFARE Ultralight", id: Data(id), idLabel: label, makerCode: maker).lines
        return Dictionary(lines.map { ($0.label, $0.value) }, uniquingKeysWith: { first, _ in first })
    }

    func testIDs() {
        XCTAssertEqual(tag([0x08, 0x1F, 0xC2, 0x7A])["ID kind"], "Random, changes each time")
        XCTAssertEqual(tag([0x2F, 0x1F, 0xC2, 0x7A])["ID kind"], "Fixed, not unique")
        XCTAssertNil(tag([0x12, 0x1F, 0xC2, 0x7A])["ID kind"]); XCTAssertNil(tag([0x04, 0x1F, 0xC2, 0x7A])["Chip maker"])
        XCTAssertEqual(tag([0x04, 0xA2, 0x3B, 0x1C, 0x5D, 0x6E, 0x80])["Chip maker"], "NXP")
        XCTAssertEqual(tag([0x04, 0xA2, 0x3B, 0x1C, 0x5D, 0x6E, 0x80])["ID"], "04:A2:3B:1C:5D:6E:80")
        XCTAssertEqual(tag([0x1F, 0xA2, 0x3B, 0x1C, 0x5D, 0x6E, 0x80])["Chip maker"], "0x1F")
        XCTAssertEqual(tag([0xE0, 0x07, 1, 2, 3, 4, 5, 6], maker: 7)["Chip maker"], "Texas Instruments")
        XCTAssertNil(tag([0x01, 0x27, 1, 2, 3, 4, 5, 6], label: "IDm")["Chip maker"])
        XCTAssertNil(tag([0x08, 1, 2, 3], label: "PUPI")["ID kind"])
    }

    func testTypeTitleAndState() {
        var tag = NFCTagReading(type: "MIFARE Ultralight", id: Data([0x04, 1, 2, 3, 4, 5, 6]), version: Data([0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x11, 0x03]), ndef: .readOnly(capacity: 492))
        XCTAssertEqual(tag.title, "NTAG215"); XCTAssertEqual(tag.subtitle, "04:01:02:03:04:05:06"); XCTAssertNil(tag.kind)
        XCTAssertTrue(tag.lines.contains(.init("Writable", "No, read only"))); XCTAssertTrue(tag.lines.contains(.init("Family", "MIFARE Ultralight")))
        tag.records = [record(0, "", []), uri(4, "example.com")]
        XCTAssertEqual(tag.title, "https://example.com"); XCTAssertEqual(tag.subtitle, "Web address · NTAG215"); XCTAssertEqual(tag.kind, .uri)
        tag.version = Data([0x00, 0x04, 0x04, 0x05, 0x02, 0x02, 0x15, 0x03])
        XCTAssertEqual(tag.typeText, "MIFARE Ultralight")
    }
}
