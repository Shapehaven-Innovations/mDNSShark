// mDNSSharkTests/ARPRowsTests.swift
import Combine
import DeviceFingerprint
import Foundation
import Testing
@testable import mDNSShark

private let start = Date(timeIntervalSince1970: 1_800_000_000)

/// An entry that answered `age` seconds before the scan started.
private func entry(_ ip: String, mac: String? = nil, age: Int = 0, linked: Bool = true) -> ARPTableEntry {
    ARPTableEntry(ipAddress: ip, macAddress: mac, expires: Int32(1_800_001_200 - age), hasLinkAddress: linked)
}

@Suite("Which ARP answers become rows")
struct ARPRowsTests {
    private func addresses(_ range: ClosedRange<Int>) -> [String] { range.map { "192.0.2.\($0)" } }

    private func plan(_ entries: [ARPTableEntry], listed: Set<String> = [], assumed: Set<String> = [], swept: Set<String>? = nil,
                      subnet: LocalInterfaces.IPv4Subnet? = LocalInterfaces.IPv4Subnet(network: 0xC0000200, prefixLength: 24),
                      own: Set<String> = ["192.0.2.20"]) -> ARPRows.Plan {
        ARPRows.plan(entries: entries, listed: listed, assumed: assumed, swept: swept ?? Set(addresses(1...254)), subnet: subnet, own: own,
                     scanStart: start, maxAge: 1200)
    }

    @Test func anAnswerGivesOneRow() {
        #expect(plan([entry("192.0.2.77")]) == ARPRows.Plan(rows: ["192.0.2.77"]))
        #expect(plan([]) == ARPRows.Plan())
    }

    @Test func noAnswerOrAnOldOneGivesNone() {
        #expect(plan([entry("192.0.2.77", linked: false), entry("192.0.2.78", age: 190)]).rows.isEmpty)
    }

    @Test func ownListedAndReservedAddressesGiveNone() {
        let entries = ["192.0.2.20", "192.0.2.30", "192.0.2.0", "192.0.2.255", "198.51.100.7"].map { entry($0) }
        #expect(plan(entries, listed: ["192.0.2.30"]) == ARPRows.Plan())
    }

    @Test func aWiderSubnetCountsOutsideTheSweptRange() {
        let wide = LocalInterfaces.IPv4Subnet(network: 0xC6336400, prefixLength: 23)
        let swept = Set((1...254).map { "198.51.100.\($0)" })
        #expect(plan([entry("198.51.101.9"), entry("198.51.100.255"), entry("198.51.101.255")], swept: swept, subnet: wide).rows == ["198.51.100.255", "198.51.101.9"])
        #expect(plan([entry("198.51.101.9"), entry("198.51.100.9")], swept: swept, subnet: nil).rows == ["198.51.100.9"])
    }

    @Test func anAddressWithTheMACOfOneListedDeviceJoinsIt() {
        let router = "aa:bb:cc:00:00:01"
        let result = plan([entry("192.0.2.1", mac: router, age: 900), entry("192.0.2.7", mac: router), entry("192.0.2.8", mac: "AA:BB:CC:0:0:1")], listed: ["192.0.2.1"])
        #expect(result == ARPRows.Plan(extraAddresses: ["192.0.2.1": ["192.0.2.7", "192.0.2.8"]]))
    }

    @Test func aMACSharedByListedDevicesDoesNotOwnTheAddress() {
        let repeater = "aa:bb:cc:00:00:02"
        #expect(plan(["192.0.2.5", "192.0.2.6", "192.0.2.7"].map { entry($0, mac: repeater) }, listed: ["192.0.2.5", "192.0.2.6"]) == ARPRows.Plan(rows: ["192.0.2.7"]))
    }

    @Test func twoNewAddressesWithOneMACGiveOneRow() {
        let mac = "aa:bb:cc:00:00:03"
        #expect(plan([entry("192.0.2.41", mac: mac), entry("192.0.2.9", mac: mac)]) == ARPRows.Plan(rows: ["192.0.2.9"], extraAddresses: ["192.0.2.9": ["192.0.2.41"]]))
    }

    @Test func answersForNearlyEveryAddressGiveNoRows() {
        // 10 listed, the phone among them, and 240 of the other 244 answer.
        let listed = Set(addresses(11...20)), others = addresses(1...10) + addresses(21...250)
        #expect(plan(others.map { entry($0) }, listed: listed, assumed: ["192.0.2.11"]) == ARPRows.Plan(answersForAll: true))
        let proxied = others.map { entry($0, mac: "aa:bb:cc:00:00:01") } + [entry("192.0.2.11", mac: "aa:bb:cc:00:00:01"), entry("192.0.2.251", mac: "aa:bb:cc:00:00:09")]
        #expect(plan(proxied, listed: listed) == ARPRows.Plan(rows: ["192.0.2.251"], answersForAll: true))
    }

    @Test func aFullNetworkOfDifferentMACsIsListed() {
        let all = addresses(21...254)
        let entries = all.enumerated().map { entry($1, mac: String(format: "aa:bb:cc:00:01:%02x", $0)) }
        let result = plan(entries, listed: Set(addresses(1...20)))
        #expect(result.rows == all && !result.answersForAll)
    }

    @Test func fewAddressesAreAllListed() {
        #expect(plan(addresses(30...48).map { entry($0) }, swept: Set(addresses(30...48))).rows.count == 19)
        #expect(plan(addresses(30...49).map { entry($0) }, swept: Set(addresses(30...49))).answersForAll)
    }

    @Test func anAssumedRouterThatAnsweredIsConfirmed() {
        #expect(plan([entry("192.0.2.1")], listed: ["192.0.2.1"], assumed: ["192.0.2.1"]) == ARPRows.Plan(confirmed: ["192.0.2.1"]))
        #expect(plan([entry("192.0.2.1", linked: false)], listed: ["192.0.2.1"], assumed: ["192.0.2.1"]) == ARPRows.Plan())
    }
}

@MainActor
@Suite("ARP answers in a scan", .serialized)
struct ARPScanTests {
    private func fixture(_ entries: [ARPTableEntry]) -> LANFixture {
        let f = LANFixture(entries: entries)
        f.vm.scanner.sweep = { _ in }
        f.vm.scanner.discover = { _, _ in }
        return f
    }

    @Test func aSilentDeviceIsListedWithItsSourceAndCountsAsHeard() throws {
        let f = fixture([entry("192.168.1.77", age: 100), entry("192.168.1.78")])
        f.vm.scanner.scanNetwork(duration: 30)
        defer { f.vm.scanner.cancelScan() }
        f.vm.scanner.applyARP(token: f.vm.scanner.scanToken)
        f.vm.scanner.applyARP(token: f.vm.scanner.scanToken)
        #expect(f.vm.scanner.devices.compactMap(\.resolvedIPAddress) == ["192.168.1.77", "192.168.1.78"])
        f.vm.apply(raw: f.vm.scanner.devices)
        let row = try #require(f.vm.devices.first { $0.ipAddress == "192.168.1.77" })
        #expect(PortsAndServices(device: row).notes == ["ARP reply"])
        #expect(f.observation("192.168.1.77")?.answered == true)
        #expect(f.observation("192.168.1.78")?.answered == true)
    }

    @Test func aMACSharedWithAnotherAddressIsNotEvidence() {
        let mac = "a4:77:33:00:00:01"
        for other in ["a4:77:33:00:00:02", mac] {
            let f = LANFixture(lookup: { _ in .resolved("a4:77:33:00:00:09") }, entries: [entry("192.168.1.77", mac: mac, age: 100), entry("192.168.1.50", mac: other, age: 100)])
            let row = LANFixture.sweep("192.168.1.77", answer: nil)
            row.answeredARP = true
            f.vm.apply(raw: [row])
            f.settle("192.168.1.77", [DeviceEnrichment(mac: mac, manufacturer: nil, inferredOS: nil, openPorts: [], source: .arpTableLookup)])
            #expect(f.observation("192.168.1.77")?.macs == (other == mac ? [] : [mac]))
            #expect(f.observation("192.168.1.77")?.answered == true)
        }
    }

    @Test func aRowHeldByAnotherAnswerKeepsTheStricterRule() {
        let f = fixture([entry("192.168.1.77", age: 100)])
        f.vm.apply(raw: [LANFixture.sweep("192.168.1.77", answer: nil)])
        #expect(f.observation("192.168.1.77")?.answered == false)
    }

    @Test func aFurtherAddressThatGetsItsOwnRowLeavesTheOther() {
        let f = fixture([])
        let owner = LANFixture.bonjour("192.168.1.50")
        owner.arpAddresses = ["192.168.1.7", "192.168.1.8"]
        f.vm.apply(raw: [owner, LANFixture.bonjour("192.168.1.7")])
        #expect(f.vm.devices.map(\.addresses) == [["192.168.1.7"], ["192.168.1.8", "192.168.1.50"]])
    }

    @Test func theNoteAppearsWithoutANewRow() async throws {
        let f = fixture((21...254).map { entry("192.168.1.\($0)") })
        f.vm.scanner.scanNetwork(duration: 0.1)
        for _ in 0..<300 where !f.vm.arpAnswersForAll { try await Task.sleep(for: .milliseconds(10)) }
        #expect(f.vm.arpAnswersForAll && f.vm.devices.isEmpty)
    }

    @Test func aFurtherAddressIsShownAndNotChecked() throws {
        let mac = "aa:bb:cc:00:00:05"
        let f = fixture([entry("192.168.1.50", mac: mac), entry("192.168.1.7", mac: mac)])
        f.vm.scanner.scanNetwork(duration: 30)
        defer { f.vm.scanner.cancelScan() }
        f.vm.scanner.devices = [LANFixture.bonjour("192.168.1.50")]
        f.vm.scanner.applyARP(token: f.vm.scanner.scanToken)
        f.vm.apply(raw: f.vm.scanner.devices)
        #expect(f.vm.devices.map(\.ipAddress) == ["192.168.1.50"])
        #expect(Set(f.vm.devices.first?.addresses ?? []) == ["192.168.1.50", "192.168.1.7"])
        #expect(f.observation("192.168.1.50")?.ipv4s == ["192.168.1.50"])
    }

    @Test func anAssumedRouterStopsBeingAssumed() throws {
        let f = fixture([entry("192.168.1.1")])
        f.vm.scanner.scanNetwork(duration: 30)
        defer { f.vm.scanner.cancelScan() }
        f.vm.scanner.devices = [LANFixture.sweep("192.168.1.1", answer: nil, assumed: true)]
        f.vm.scanner.applyARP(token: f.vm.scanner.scanToken)
        f.vm.apply(raw: f.vm.scanner.devices)
        let row = try #require(f.vm.devices.first)
        #expect(!row.isAssumedGateway && PortsAndServices(device: row).notes == ["ARP reply"])
    }

    @Test func anOldScanAddsNothing() {
        let f = fixture([entry("192.168.1.77")])
        f.vm.scanner.scanNetwork(duration: 30)
        let old = f.vm.scanner.scanToken
        f.vm.scanner.cancelScan()
        f.vm.scanner.applyARP(token: old)
        f.vm.scanner.scanNetwork(duration: 30)
        defer { f.vm.scanner.cancelScan() }
        f.vm.scanner.applyARP(token: old)
        #expect(f.vm.scanner.devices.isEmpty)
    }

    @Test func theRowIsThereWhenTheScanFinishes() async throws {
        let f = fixture([entry("192.168.1.77")])
        var atFinish: [String]?
        let subscription = f.vm.scanFinished.sink { atFinish = f.vm.devices.map(\.ipAddress) }
        defer { subscription.cancel() }
        f.vm.scanner.scanNetwork(duration: 0.1)
        for _ in 0..<300 where atFinish == nil { try await Task.sleep(for: .milliseconds(10)) }
        #expect(atFinish == ["192.168.1.77"])
    }
}
