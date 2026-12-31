import Testing
import Foundation
import WidgetSnapshot
@testable import mDNSShark

@Suite("New Devices widget data")
struct NewDeviceBriefsTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let home = LANNetwork(subnet: "192.168.1.0/24", gatewayMAC: "3c:aa:00:00:00:01")

    private func record(_ name: String, user: String? = nil, lastSeen: TimeInterval = 0) -> LANRecord {
        LANRecord(userName: user, firstSeen: now, lastSeen: now.addingTimeInterval(lastSeen), lastObserved: LANLastObserved(name: name, ip: "192.168.1.30", type: DeviceType.printer.rawValue))
    }

    private func entry(_ seconds: TimeInterval, _ records: [LANRecord], kind: LANChangeKind = .firstSeen, on network: LANNetwork? = nil, wifi: String? = nil) -> LANScanEntry {
        let at = now.addingTimeInterval(seconds)
        return LANScanEntry(startedAt: at, updatedAt: at, network: network ?? home, wifi: wifi.map { WiFiNetwork(ssid: $0) }, bound: [], seen: [], snapshots: [:],
                            events: records.map { LANChangeEvent(kind: kind, recordID: $0.id, name: "then") })
    }

    private func make(_ entries: [LANScanEntry], _ records: [LANRecord], rows: [UUID: DiscoveredDevice] = [:], showsEnding: Bool = true, latest: LANScanEntry? = nil) -> [DeviceBrief] {
        NewDeviceBriefs.make(entries: entries, latest: latest ?? entry(0, []), records: records, rows: rows, now: now, showsEnding: showsEnding)
    }

    @Test func newestFirstWithinADay() {
        let a = record("a"), b = record("b"), old = record("old")
        #expect(make([entry(-86_400, [old]), entry(-7200, [a]), entry(-60, [b])], [a, b, old]).map(\.name) == ["b", "a"])
    }

    @Test func aDeviceThatLeftKeepsItsLastSeen() {
        let gone = record("printer.lan", lastSeen: -7200)
        let brief = make([entry(-7200, [gone]), entry(-60, [gone], kind: .notSeen)], [gone]).first
        #expect(brief?.lastSeen == now.addingTimeInterval(-7200))
        #expect(brief?.isListed == false && brief?.name == "printer.lan" && brief?.ip == "192.168.1.30")
        #expect(brief?.symbol == DeviceType.printer.symbol)
        #expect(make([entry(-7200, [gone])], [gone], showsEnding: false).first?.name == "printer")
    }

    @Test func aListedDeviceShowsWhatItsRowShows() {
        let r = record("then")
        let row = DiscoveredDevice(hostname: "Living Room TV", ipAddress: "192.168.1.77", macAddress: "AA:BB:CC:00:00:01")
        let brief = make([entry(-60, [r])], [r], rows: [r.id: row]).first
        #expect(brief?.name == "Living Room TV" && brief?.ip == "192.168.1.77" && brief?.mac == "AA:BB:CC:00:00:01" && brief?.isListed == true)
    }

    @Test func theSameAddressRangeOnAnotherWiFiIsLeftOut() {
        let bare = LANNetwork(subnet: "192.168.1.0/24"), a = record("a")
        let seenAtHome = entry(-3600, [a], on: bare, wifi: "Home")
        #expect(make([seenAtHome], [a], latest: entry(0, [], on: bare, wifi: "Office")).isEmpty)
        #expect(make([seenAtHome], [a], latest: entry(0, [], on: bare, wifi: "Home")).count == 1)
    }

    @Test func otherNetworksOtherChangesAndDeletedRecordsAreLeftOut() {
        let a = record("a"), back = record("back"), deleted = record("deleted")
        let far = LANNetwork(subnet: "10.0.0.0/24")
        #expect(make([entry(-90, [a], on: far), entry(-60, [back], kind: .returned), entry(-30, [deleted])], [a, back]).isEmpty)
    }
}
