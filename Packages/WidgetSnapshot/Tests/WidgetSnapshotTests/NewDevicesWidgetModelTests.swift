import Testing
import Foundation
@testable import WidgetSnapshot

@Suite("New Devices model")
struct NewDevicesWidgetModelTests {
    let scan = Date(timeIntervalSince1970: 2_000_000)

    func brief(_ name: String, ip: String = "192.168.1.41", listed: Bool = true, first: TimeInterval = -600, last: TimeInterval? = 0) -> DeviceBrief {
        DeviceBrief(key: name, name: name, ip: ip, mac: "AA:BB:CC:DD:EE:FF", isListed: listed, symbol: "printer",
                    firstSeen: scan.addingTimeInterval(first), lastSeen: last.map(scan.addingTimeInterval))
    }

    func model(_ briefs: [DeviceBrief], after: TimeInterval = 240) throws -> NewDevicesWidgetModel {
        let s = WidgetSnapshot(version: 1, scannedAt: scan, subnet: nil, counts: .zero, typeCounts: [:], history: [], newDevices: briefs)
        guard case .loaded(let m) = NewDevicesWidgetModel.make(.loaded(s), now: scan.addingTimeInterval(after), isScanRunning: false) else {
            throw CancellationError()
        }
        return m
    }

    @Test("each device says when it was last seen, also one that left")
    func lastSeen() throws {
        let m = try model([brief("printer.lan"), brief("Camera", ip: "192.168.1.57", last: -7200 + 240)])
        #expect(m.rows.map(\.seenText) == ["4 min ago", "2 hr ago"])
        #expect(m.countText == "2" && m.unit == "new devices" && m.shortText == "2 new devices")
        #expect(m.accessibilityLabel(shown: 1) == "2 new devices in the last 24 hours. printer.lan, 192.168.1.41, last seen 4 minutes ago. scanned 4 minutes ago")
        #expect(m.moreText(shown: 1) == "1 more" && m.moreText(shown: 2) == nil)
    }

    @Test("none, and one")
    func counts() throws {
        let none = try model([])
        #expect(none.countText == "None" && none.unit == nil && none.shortText == "No new devices")
        #expect(try model([brief("a")]).shortText == "1 new device")
        #expect(try model((0..<50).map { brief("d\($0)") }).countText == "50+")
    }

    @Test("a device stops being new after 24 hours, without a new scan")
    func ages() throws {
        #expect(try model([brief("a", first: 0)], after: 86_399).rows.count == 1)
        #expect(try model([brief("a", first: 0)], after: 86_400).rows.isEmpty)
        #expect(try model([brief("a")], after: 3600).isStale)
    }

    @Test("entries saved by earlier versions are left out")
    func olderEntries() throws { #expect(try model([brief("a", last: nil)]).rows.isEmpty) }

    @Test("a name that is the address is not repeated")
    func addressOnly() throws { #expect(try model([brief("192.168.1.41")]).rows.first?.ip == "") }

    @Test("a row opens its device only while the app lists it")
    func links() throws {
        let m = try model([brief("a"), brief("b", listed: false)])
        #expect(m.rows[0].url.absoluteString == "mdnsshark://device?mac=AA:BB:CC:DD:EE:FF&ip=192.168.1.41")
        #expect(m.rows[1].url == WidgetLink.devicesTab)
    }

    @Test("missing and newer files")
    func states() {
        #expect(NewDevicesWidgetModel.make(.missing, now: scan, isScanRunning: false) == .noScan)
        #expect(NewDevicesWidgetModel.make(.newer(version: 2), now: scan, isScanRunning: false) == .needsUpdate)
    }
}
