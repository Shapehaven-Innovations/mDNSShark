// mDNSSharkTests/ARPGateTests.swift
import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("ARP gate: the MAC is read before anything is sent, then every device is probed")
struct ARPGateTests {
    /// Every send the view model makes, in order, plus each ARP read, so a test can check what happened before what.
    private final class Recorder {
        var events: [String] = []
        var probes: [String] = []
        var fetches: [String] = []
        var wifi: [String] = []
        var triggers: [String] = []
        var lookups: [String] = []
    }

    private final class Counter { var value = 0 }

    private let phone = "10.10.30.5"
    private let paxMAC = "00:17:6f:01:02:03"
    private let appleMAC = "f0:d1:a9:01:02:03"
    private let fast = ARPGate.Timing(pollInterval: .milliseconds(10), maxWait: .milliseconds(30))

    private func viewModel(_ rec: Recorder, arp: @escaping (String) -> ARPLookup) -> NetworkScanViewModel {
        let subnet = LocalInterfaces.IPv4Subnet(network: LocalInterfaces.ipv4Value("10.10.30.0")!, prefixLength: 24)
        let own = LocalInterfaces.OwnAddresses(primary: [phone], all: [phone], ipv4Subnets: [subnet])
        return NetworkScanViewModel(
            ownAddresses: { own },
            probe: { ip, _ in rec.probes.append(ip); rec.events.append("probe") },
            descriptionFetch: { ip, _ in rec.fetches.append(ip); rec.events.append("fetch") },
            googleWifi: { ip in rec.wifi.append(ip); rec.events.append("wifi") },
            arpLookup: { ip in rec.lookups.append(ip); rec.events.append("arp"); return arp(ip) },
            arpTrigger: { ip in rec.triggers.append(ip); rec.events.append("trigger") },
            arpGateTiming: fast)
    }

    /// A Cast row with a LOCATION, so the description fetch and the Google Wifi probe both fire.
    private func castRow(ip: String, host: String) -> [NetworkScanner.Device] {
        func row(_ name: String, location: URL?) -> NetworkScanner.Device {
            let row = NetworkScanner.Device(serviceName: name, serviceDomain: "local.", serviceType: "_googlecast._tcp")
            row.resolvedIPAddress = ip
            row.hostName = host
            row.port = 8009
            row.resolveSettled = true
            row.locationURL = location
            return row
        }
        return [row("Cast", location: nil), row("Cast2", location: URL(string: "http://\(ip):49152/desc.xml"))]
    }

    private func waitUntil(_ condition: () -> Bool) async {
        for _ in 0..<200 where !condition() { try? await Task.sleep(for: .milliseconds(10)) }
    }

    @Test("every MAC vendor gets the standard probes at once, payment and roadside makers included", arguments: ["00:17:6f:01:02:03", "00:04:81:01:02:03"])
    func everyVendorIsProbed(mac: String) {
        let rec = Recorder()
        let vm = viewModel(rec) { _ in .resolved(mac) }

        let devices = vm.merge(raw: castRow(ip: "10.10.30.40", host: "till.local."))

        #expect(rec.probes == ["10.10.30.40"])
        #expect(rec.fetches == ["10.10.30.40"])
        #expect(rec.wifi == ["10.10.30.40"])
        #expect(rec.triggers.isEmpty)
        #expect(rec.events.first == "arp")
        #expect(devices.first?.probeCoverage == .pending)
    }

    @Test("an unknown vendor fans out as before, with the ARP read first")
    func unknownVendorFansOut() {
        let rec = Recorder()
        let vm = viewModel(rec) { _ in .resolved(appleMAC) }

        let devices = vm.merge(raw: castRow(ip: "10.10.30.41", host: "tv.local."))

        #expect(rec.probes == ["10.10.30.41"])
        #expect(rec.fetches == ["10.10.30.41"])
        #expect(rec.wifi == ["10.10.30.41"])
        #expect(rec.events.first == "arp")
        #expect(devices.first?.probesSettled == false)
    }

    @Test("a host with no ARP entry waits, sends the one trigger, then fans out, and nothing is sent before the last ARP read")
    func missingEntryWaitsThenFansOut() async {
        let rec = Recorder()
        let vm = viewModel(rec) { _ in .missing }

        let first = vm.merge(raw: castRow(ip: "10.10.30.42", host: "box.local."))
        #expect(rec.probes.isEmpty && rec.fetches.isEmpty && rec.wifi.isEmpty)
        #expect(first.first?.probesSettled == false)

        await waitUntil { !rec.probes.isEmpty }

        #expect(rec.probes == ["10.10.30.42"])
        #expect(rec.fetches == ["10.10.30.42"])
        #expect(rec.wifi == ["10.10.30.42"])
        #expect(rec.triggers == (ARPGate.sendsNBSTATTriggerAfterWait ? ["10.10.30.42"] : []))
        #expect(rec.lookups.count >= 3)
        let lastARP = rec.events.lastIndex(of: "arp") ?? .max
        let firstSend = rec.events.firstIndex { $0 == "probe" || $0 == "fetch" || $0 == "wifi" } ?? -1
        #expect(lastARP < firstSend)
        _ = vm.merge(raw: castRow(ip: "10.10.30.42", host: "box.local."))
        #expect(!(vm.rawEnrichmentsByIP["10.10.30.42"] ?? []).contains { $0.source == .arpTableLookup })
    }

    @Test("an entry that appears during the wait ends it, with no trigger")
    func entryAppearingDuringWaitEndsIt() async {
        let rec = Recorder()
        let reads = Counter()
        let vm = viewModel(rec) { _ in
            reads.value += 1
            return reads.value < 3 ? .missing : .resolved(paxMAC)
        }

        _ = vm.merge(raw: castRow(ip: "10.10.30.43", host: "till2.local."))
        await waitUntil { !rec.probes.isEmpty }

        #expect(rec.probes == ["10.10.30.43"])
        #expect(rec.triggers.isEmpty)
        #expect(reads.value == 3)
    }

    @Test("an off-subnet host is gated by A0 first: no ARP read, no sends, settled")
    func offSubnetGatedBeforeARP() {
        let rec = Recorder()
        let vm = viewModel(rec) { _ in .resolved(paxMAC) }

        let devices = vm.merge(raw: castRow(ip: "10.10.10.87", host: "cam.local."))

        #expect(rec.lookups.isEmpty)
        #expect(rec.probes.isEmpty && rec.fetches.isEmpty && rec.wifi.isEmpty)
        #expect(devices.first?.probesSettled == true)
        #expect(devices.first?.isOnLocalSubnet == false)
    }

    @Test("a rescan during the ARP wait cancels it: no sends from the old scan, and the next merge reads ARP again")
    func rescanDuringWaitCancelsGate() async {
        let rec = Recorder()
        let reads = Counter()
        let slow = ARPGate.Timing(pollInterval: .milliseconds(100), maxWait: .milliseconds(300))
        let subnet = LocalInterfaces.IPv4Subnet(network: LocalInterfaces.ipv4Value("10.10.30.0")!, prefixLength: 24)
        let own = LocalInterfaces.OwnAddresses(primary: [phone], all: [phone], ipv4Subnets: [subnet])
        let vm = NetworkScanViewModel(
            ownAddresses: { own },
            probe: { ip, _ in rec.probes.append(ip) },
            descriptionFetch: { ip, _ in rec.fetches.append(ip) },
            googleWifi: { ip in rec.wifi.append(ip) },
            arpLookup: { _ in reads.value += 1; return reads.value == 1 ? .missing : .resolved(appleMAC) },
            arpTrigger: { ip in rec.triggers.append(ip) },
            arpGateTiming: slow)
        let rows = castRow(ip: "10.10.30.45", host: "late.local.")

        _ = vm.merge(raw: rows)
        #expect(reads.value == 1)
        vm.resetForNewScan()
        try? await Task.sleep(for: .milliseconds(600))
        #expect(rec.probes.isEmpty && rec.fetches.isEmpty && rec.wifi.isEmpty && rec.triggers.isEmpty)

        _ = vm.merge(raw: rows)
        #expect(reads.value == 2)
        #expect(rec.probes == ["10.10.30.45"])
    }

    @Test("an IPv6-only effective address is never gated or probed: no ARP read, no probe set")
    func ipv6OnlyPassesUngated() {
        let rec = Recorder()
        let vm = viewModel(rec) { _ in .resolved(paxMAC) }

        let devices = vm.merge(raw: castRow(ip: "fd00::40", host: "v6.local."))

        #expect(rec.lookups.isEmpty)
        #expect(rec.probes.isEmpty)
    }

    @Test("the phone's own row never waits for an ARP entry")
    func ownRowNeverWaits() {
        let rec = Recorder()
        let vm = viewModel(rec) { _ in .missing }
        let phoneRow = NetworkScanner.Device(serviceName: "Phone", serviceDomain: "local.", serviceType: "_rdlink._tcp")
        phoneRow.resolvedIPAddress = phone
        phoneRow.hostName = "phone.local."
        phoneRow.port = 49152
        phoneRow.resolveSettled = true

        let devices = vm.merge(raw: [phoneRow])

        #expect(devices.contains { $0.ipAddress == phone })
        #expect(rec.probes == [phone])
    }
}
