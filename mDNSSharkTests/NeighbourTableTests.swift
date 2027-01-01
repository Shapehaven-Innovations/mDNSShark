// mDNSSharkTests/NeighbourTableTests.swift
import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("ARP and IPv6 neighbours on the device page")
struct NeighbourTableTests {
    private let mac = "00:00:5e:00:53:01"

    private func entry(_ ip: String, mac: String? = nil, linked: Bool = true, expires: Int32 = 1_800_001_200, index: Int = 4) -> ARPTableEntry {
        ARPTableEntry(ipAddress: ip, macAddress: mac, expires: expires, hasLinkAddress: linked, interfaceIndex: index)
    }

    private func table(_ ipv4: [ARPTableEntry] = [], _ ipv6: [ARPTableEntry] = []) -> NeighbourTable {
        NeighbourTable(ipv4: ipv4, ipv6: ipv6, maxAge: 1200) { $0 == 4 ? "en0" : nil }
    }

    @Test func aReplyNamesItsInterfaceAndTime() {
        let now = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down)), time = now.formatted(date: .omitted, time: .shortened)
        let expires = Int32(now.timeIntervalSince1970) + 1200
        #expect(table([entry("192.0.2.7", expires: expires)]).arpLines(for: ["192.0.2.7"]) == ["en0, answered \(time)"])
        #expect(table([entry("192.0.2.7", expires: expires, index: 9)]).arpLines(for: ["192.0.2.7"]) == ["interface 9, answered \(time)"])
    }

    @Test func anOlderReplyNamesItsDay() {
        let old = Date(timeIntervalSince1970: 1_700_000_000).formatted(date: .abbreviated, time: .shortened)
        #expect(table([entry("192.0.2.7", expires: 1_700_001_200)]).arpLines(for: ["192.0.2.7"]) == ["en0, answered \(old)"])
    }

    @Test func anEntryWithoutExpiryIsPermanent() {
        #expect(table([entry("192.0.2.7", expires: 0)]).arpLines(for: ["192.0.2.7"]) == ["en0, permanent"])
    }

    @Test func anUnfinishedOrForeignEntryShowsNothing() {
        #expect(table([entry("192.0.2.7", linked: false), entry("192.0.2.8")]).arpLines(for: ["192.0.2.7"]).isEmpty)
        #expect(table().arpLines(for: ["192.0.2.7"]).isEmpty)
    }

    @Test func anIPv6NeighbourJoinsOnlyByItsVisibleMAC() {
        let t = table([], [entry("fe80::7%en0", mac: mac), entry("2001:db8::7", mac: mac), entry("2001:db8::8", mac: "00:00:5e:00:53:02"), entry("2001:db8::9")])
        #expect(t.ipv6Addresses(mac: "00-00-5E-00-53-01", known: []) == ["2001:db8::7", "fe80::7%en0"])
        #expect(t.ipv6Addresses(mac: nil, known: []).isEmpty)
        // The hidden address is the same for every device, so it joins nothing.
        #expect(t.ipv6Addresses(mac: "02:00:00:00:00:00", known: []).isEmpty)
    }

    @Test func aKnownIPv6AddressIsNotListedTwice() {
        let t = table([], [entry("fe80::7%en0", mac: mac), entry("2001:db8::7", mac: mac)])
        #expect(t.ipv6Addresses(mac: mac, known: ["192.0.2.7", "FE80::7%4", "2001:DB8:0::7"]).isEmpty)
    }

    @Test func theViewModelReadsBothTables() async {
        let vm = NetworkScanViewModel(ownAddresses: { ["192.0.2.2"] }, probe: { _, _ in })
        #expect(await vm.neighbourTable().ipv4.isEmpty)
        let v4 = entry("192.0.2.7"), v6 = entry("2001:db8::7", mac: mac)
        vm.arpEntries = { [v4] }
        vm.ipv6Neighbours = { [v6] }
        let read = await vm.neighbourTable()
        #expect(read.ipv4 == [v4] && read.ipv6 == [v6])
    }
}
