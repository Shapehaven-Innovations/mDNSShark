import DeviceFingerprint
import Foundation
import Testing
@testable import mDNSShark

@Suite("The packet list can hide this app's own scan")
struct ScanTrafficFilterTests {
    private static let probed = Date(timeIntervalSince1970: 1_800_000_000)
    private let filter = ScanTrafficFilter(probes: [.init(ip: "192.168.1.20", port: 554, at: probed)])

    private func packet(to ip: String = "192.168.1.20", port: Int = 554, after seconds: TimeInterval = 0, direction: PacketDirection = .outbound,
                        name: String = "TCP", decrypted: Int? = nil) -> PacketModel {
        let isOut = direction == .outbound
        return PacketModel(frameNumber: 1, timestamp: Self.probed + seconds, sourceIP: isOut ? "100.64.0.2" : ip,
                           destinationIP: isOut ? ip : "100.64.0.2", sourcePort: isOut ? 51_000 : port, destinationPort: isOut ? port : 51_000,
                           protocolName: name, length: 40, info: "SYN", hexDump: "", direction: direction, decryptedSequence: decrypted)
    }

    @Test func bothDirectionsOfAProbeAreHidden() {
        #expect(filter.hides(packet()))
        #expect(filter.hides(packet(after: 0.2, direction: .inbound)))
    }

    @Test func otherPortsAndHostsAreShown() {
        #expect(!filter.hides(packet(port: 443)))
        #expect(!filter.hides(packet(to: "192.168.1.21")))
        // The local port of an outbound packet does not count as the probed one.
        let swapped = PacketModel(frameNumber: 1, timestamp: Self.probed, sourceIP: "192.168.1.20", destinationIP: "192.0.2.1", sourcePort: 554,
                                  destinationPort: 443, protocolName: "TCP", length: 40, info: "", hexDump: "")
        #expect(!filter.hides(swapped))
    }

    @Test func onlyTheSecondsAroundTheProbeAreHidden() {
        #expect(filter.hides(packet(after: -0.9)) && filter.hides(packet(after: 9.9)))
        #expect(!filter.hides(packet(after: -2)) && !filter.hides(packet(after: 11)))
        let twice = ScanTrafficFilter(probes: [0.0, 60].map { .init(ip: "192.168.1.20", port: 554, at: Self.probed + $0) })
        #expect(twice.hides(packet(after: 65)) && !twice.hides(packet(after: 30)))
    }

    @Test func discoveryDNSAndDecryptedRequestsAreNeverHidden() {
        #expect(!filter.hides(packet(name: "DNS")) && !filter.hides(packet(name: "mDNS")))
        #expect(!filter.hides(packet(to: "239.255.255.250", port: 1900, name: "UDP")))
        #expect(!filter.hides(packet(name: "HTTPS", decrypted: 1)))
    }

    @Test func anInterfaceSuffixIsIgnored() {
        let linkLocal = ScanTrafficFilter(probes: [.init(ip: "fe80::1%en0", port: 554, at: Self.probed)])
        #expect(linkLocal.hides(packet(to: "fe80::1")))
    }

    @Test func noProbesHideNothing() {
        #expect(!ScanTrafficFilter(probes: []).hides(packet()))
        #expect(!ScanTrafficLedger().hasProbes && !ScanTrafficLedger().filter().hides(packet()))
    }

    @Test func ledgerKeepsTheNewestProbes() {
        let ledger = ScanTrafficLedger()
        let count = 2 * ScanTrafficLedger.maxProbes + 5
        for port in 0..<count { ledger.record(ip: "192.168.1.20", port: port) }
        #expect(ledger.probes().count == ScanTrafficLedger.maxProbes)
        #expect(ledger.probes().first?.port == count - ScanTrafficLedger.maxProbes && ledger.probes().last?.port == count - 1)
    }

    @Test func aNewProbeRenewsTheFilterAndURLsGiveTheirPort() throws {
        let ledger = ScanTrafficLedger()
        #expect(!ledger.filter().hides(packet()))
        ledger.record(ip: "192.168.1.20", port: 554, at: Self.probed)
        #expect(ledger.filter().hides(packet()))
        for text in ["http://192.168.1.1/JNAP/", "https://192.168.1.1/d.xml", "http://192.168.1.1:49152/d.xml", "http://[fe80::1]:80/d.xml"] {
            ledger.record(try #require(URL(string: text)))
        }
        #expect(ledger.probes().dropFirst().map(\.port) == [80, 443, 49_152, 80])
        #expect(ledger.probes().last?.ip == "fe80::1")
    }

    @Test func probesAreRecorded() async throws {
        let before = Date()
        _ = await withCheckedContinuation { done in
            PortScanner().scan(ip: "127.0.0.1", ports: [9, 11], timeout: 1) { done.resume(returning: $0) }
        }
        _ = await GoogleWifiStatusProbe().probe(ip: "127.0.0.1", timeout: 0.5)
        let pacer = UDPSendPacer(minimumSpacing: .zero)
        _ = await NetBIOSProbe().probe(ip: "127.0.0.1", pacer: pacer, timeout: 0.1)
        _ = await ASUSDiscoveryProbe().probe(ip: "127.0.0.1", pacer: pacer, timeout: 0.1)
        _ = await UbiquitiDiscoveryProbe().probe(ip: "127.0.0.1", pacer: pacer, timeout: 0.1)
        let ports = ScanTrafficLedger.shared.probes().filter { $0.ip == "127.0.0.1" && $0.at >= before }.map(\.port)
        #expect(Set(ports).isSuperset(of: [9, 11, 80, 137, 9_999, 10_001]))
    }

    @Test func theListIsFilteredBetweenChipAndSearch() {
        let packets = [packet(), packet(port: 443, name: "HTTPS"), packet(name: "UDP")]
        let all = packets.listed(byChip: "All", hiding: filter)
        #expect(all.packets.map(\.id) == [packets[1].id] && all.hiddenScan == 2)
        #expect(packets.listed(byChip: "UDP", hiding: filter).hiddenScan == 1)
        #expect(packets.listed(byChip: "All", hiding: nil).packets.count == 3)
        let scope = TrafficSearch.Scope(text: "443", chip: "All", decryptedOnly: false, exchanges: false, hidesScan: true)
        let found = TrafficSearch.filter(.init(scope: scope, packets: packets, rows: [], scanFilter: filter))
        #expect(found.packets.map(\.id) == [packets[1].id] && found.hiddenScan == 2)
        // The list without a search takes the same way.
        let unsearched = TrafficSearch.filter(.init(scope: .init(text: "", chip: "All", decryptedOnly: false, exchanges: false, hidesScan: true),
                                                    packets: packets, rows: [], scanFilter: filter))
        #expect(unsearched.packets.map(\.id) == [packets[1].id] && unsearched.hiddenScan == 2)
    }

    @Test func headerNamesHiddenPackets() {
        func text(shown: Int = 128, hidden: Int = 0, capturing: Bool = false, searching: Bool = false) -> String {
            PacketListHeader.text(isCapturing: capturing, shown: shown, total: 200, hiddenScan: hidden, isSearching: searching)
        }
        #expect(text() == "Capture stopped · 128 packets" && text(shown: 1, capturing: true) == "Capturing · 1 packet")
        #expect(text(shown: 1_333, hidden: 2_302) == "Capture stopped · \(1_333.formatted()) packets · \(2_302.formatted()) hidden (my scan)")
        #expect(text(hidden: 72) == "Capture stopped · 128 packets · 72 hidden (my scan)")
        #expect(PacketListHeader.text(isCapturing: false, shown: 2_990, decrypted: 41, total: 2_990, hiddenScan: 0, isSearching: false)
                == "Capture stopped · \(2_949.formatted()) packets · 41 decrypted requests")
        #expect(text(shown: 3, hidden: 72, searching: true) == "3 of 200 entries match · 72 hidden (my scan)")
    }
}
