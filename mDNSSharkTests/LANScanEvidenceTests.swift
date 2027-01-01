// mDNSSharkTests/LANScanEvidenceTests.swift
import Testing
import Foundation
import Combine
import DeviceFingerprint
@testable import mDNSShark

/// A view model on 192.168.1.0/24 with the phone at .20 and the router at .1, scan started at `start`.
@MainActor
struct LANFixture {
    static let subnet = LocalInterfaces.IPv4Subnet(network: 0xC0A80100, prefixLength: 24)
    let start = Date(timeIntervalSince1970: 1_800_000_000)
    let vm: NetworkScanViewModel

    init(gateways: [String] = ["192.168.1.1"], lookup: @escaping @Sendable (String) -> ARPLookup = { _ in .hidden },
         entries: [ARPTableEntry] = [], subnetProvider: (() -> LocalInterfaces.IPv4Subnet)? = nil) {
        vm = NetworkScanViewModel(ownAddresses: {
            LocalInterfaces.OwnAddresses(primary: ["192.168.1.20"], all: ["192.168.1.20"], ipv4Subnets: [Self.subnet],
                                         gatewaysIPv4: gateways, primarySubnet: subnetProvider?() ?? Self.subnet)
        }, probe: { _, _ in }, arpLookup: lookup)
        vm.arpEntries = { entries }
        vm.arpMaxAgeSeconds = 1200
        vm.seedScanStart(start)
    }

    /// A resolved Bonjour row, as a printer at `ip` would produce.
    static func bonjour(_ ip: String, host: String? = nil, txt: [String: String]? = nil) -> NetworkScanner.Device {
        let d = NetworkScanner.Device(serviceName: "svc-\(ip)", serviceDomain: "local", serviceType: "_ipp._tcp.")
        d.resolvedIPAddress = ip
        d.resolvedAddresses = [ip]
        if let host { d.hostName = host }
        d.txtRecords = txt
        d.resolveSettled = true
        return d
    }

    static func sweep(_ ip: String, answer: SweepAnswer? = .open(port: 80), assumed: Bool = false) -> NetworkScanner.Device {
        let d = NetworkScanner.Device(serviceName: ip, serviceDomain: "local", serviceType: "tcp")
        d.resolvedIPAddress = ip
        d.resolveSettled = true
        d.isAssumed = assumed
        d.sweepAnswer = answer
        return d
    }

    static func ssdp(usn: String, location: String) -> NetworkScanner.Device {
        let d = NetworkScanner.Device(serviceName: usn, serviceDomain: "ssdp", serviceType: "ssdp")
        d.usn = usn
        let url = URL(string: location)
        d.locationURL = url
        d.resolvedIPAddress = url?.host
        d.resolveSettled = true
        return d
    }

    /// `refused` is what a probe set that ran was refused on; nil stands for an address that was settled without probing.
    func settle(_ ip: String, _ enrichments: [DeviceEnrichment] = [], refused: [Int]? = nil, timedOut: [Int] = []) {
        vm.ingestEnrichment(ip: ip, enrichments: enrichments, completesProbeSet: true, portStates: refused.map { .init(refused: $0, timedOut: timedOut) })
    }

    func observation(_ ip: String) -> LANObservation? {
        vm.lanScanInput()?.observations.first { $0.ip == ip }
    }
}

private func mac(_ m: String, source: EnrichmentSource = .ouiLookup, ports: [Int] = []) -> DeviceEnrichment {
    DeviceEnrichment(mac: m, manufacturer: nil, inferredOS: nil, openPorts: ports, source: source)
}

/// An ARP table that shows MACs, so the scan is not in the hidden case.
private let visible: @Sendable (String) -> ARPLookup = { _ in .resolved("aa:bb:cc:00:00:01") }

@MainActor
@Suite("Inventory observations come from this scan only")
struct LANScanEvidenceTests {
    @Test func carriedMACIsNotEvidence() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        f.settle("192.168.1.30", [mac("a4:77:33:00:00:01")])
        f.vm.resetForNewScan()
        f.vm.seedScanStart(f.start)
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.vm.devices.first?.macAddress == "a4:77:33:00:00:01")   // shown from last scan
        let o = f.observation("192.168.1.30")
        #expect(o?.macs.isEmpty == true)
        #expect(o?.settled == false)
    }

    @Test func heldRowsProduceNoObservation() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        f.vm.resetForNewScan()
        f.vm.seedScanStart(f.start)
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.31", host: "lamp.local.")])
        #expect(Set(f.vm.devices.map(\.ipAddress)) == ["192.168.1.30", "192.168.1.31"])   // the old row is still shown
        #expect(f.vm.lanScanInput()?.observations.map(\.ip) == ["192.168.1.31"])
    }

    @Test func rememberedIdentityIsNotEvidence() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        f.vm.resetForNewScan()
        f.vm.seedScanStart(f.start)
        f.vm.apply(raw: [LANFixture.sweep("192.168.1.30")])
        f.settle("192.168.1.30")
        let o = f.observation("192.168.1.30")
        #expect(o != nil)
        #expect(o?.hostNames.isEmpty == true)
    }

    @Test func hostNamesComeFromThisScansRows() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "TV.local.")])
        #expect(f.observation("192.168.1.30")?.hostNames.contains("TV.local.") == true)
    }

    @Test func unsettledOrSilentRowIsNotWritten() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local."),
                         LANFixture.sweep("192.168.1.1", answer: nil, assumed: true)])
        f.settle("192.168.1.1")
        let input = f.vm.lanScanInput()
        #expect(input?.observations.first { $0.ip == "192.168.1.30" }?.settled == false)
        #expect(input?.observations.first { $0.ip == "192.168.1.1" }?.answered == false)
        let result = LANMatcher.reconcile(input?.observations ?? [], records: [], network: input?.network)
        #expect(result.records.isEmpty)
    }

    @Test func staleARPEntryIsNotMACEvidence() {
        let f = LANFixture(lookup: visible, entries: [ARPTableEntry(ipAddress: "192.168.1.30", macAddress: "a4:77:33:00:00:01",
                                                   expires: Int32(1_800_000_000 + 1200 - 60))])
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        f.settle("192.168.1.30", [mac("a4:77:33:00:00:01", source: .arpTableLookup)])
        #expect(f.observation("192.168.1.30")?.macs.isEmpty == true)
    }

    @Test func refreshedARPEntryIsEvidence() {
        let f = LANFixture(lookup: visible, entries: [ARPTableEntry(ipAddress: "192.168.1.30", macAddress: "a4:77:33:00:00:01",
                                                   expires: Int32(1_800_000_000 + 1200 + 10))])
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        f.settle("192.168.1.30", [mac("a4:77:33:00:00:01", source: .arpTableLookup)])
        #expect(f.observation("192.168.1.30")?.macs == ["a4:77:33:00:00:01"])
    }

    @Test func staleARPEntryCountsWhenTheAddressAnsweredTCP() {
        let f = LANFixture(lookup: visible, entries: [ARPTableEntry(ipAddress: "192.168.1.30", macAddress: "a4:77:33:00:00:01", expires: 0)])
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local."), LANFixture.sweep("192.168.1.30")])
        f.settle("192.168.1.30", [mac("a4:77:33:00:00:01", source: .arpTableLookup)])
        #expect(f.observation("192.168.1.30")?.macs == ["a4:77:33:00:00:01"])
    }

    @Test func hiddenARPWritesNoMAC() {
        let f = LANFixture(lookup: { _ in .hidden },
                           entries: [ARPTableEntry(ipAddress: "192.168.1.30", macAddress: "a4:77:33:00:00:01", expires: Int32(1_800_001_300))])
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.", txt: ["mac": "b8:27:eb:00:00:02"])])
        f.settle("192.168.1.30", [mac("a4:77:33:00:00:01", source: .arpTableLookup), mac("00:11:22:33:44:55", source: .ouiLookup)])
        let input = f.vm.lanScanInput()
        #expect(input?.macsHidden == true)
        #expect(input?.network?.gatewayMAC == nil)
        // TXT and NBSTAT MACs still count; the ARP one does not.
        #expect(Set(input?.observations.first?.macs ?? []) == ["b8:27:eb:00:00:02", "00:11:22:33:44:55"])
    }

    @Test func gatewayMACComesFromTheSystemGatewayOnly() {
        let lookup: @Sendable (String) -> ARPLookup = { ip in ip == "192.168.1.1" ? .resolved("AA:BB:CC:00:00:01") : .missing }
        #expect(LANFixture(lookup: lookup).vm.lanScanInput().map { $0.network?.gatewayMAC } == nil)   // no scan rows yet
        let withGateway = LANFixture(lookup: lookup)
        withGateway.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(withGateway.vm.lanScanInput()?.network?.gatewayMAC == "aa:bb:cc:00:00:01")
        // No reported gateway: the .1 guess is never looked up.
        let noGateway = LANFixture(gateways: [], lookup: lookup)
        noGateway.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(noGateway.vm.lanScanInput()?.network?.gatewayMAC == nil)
        // A gateway outside the subnet is ignored.
        let outside = LANFixture(gateways: ["10.0.0.1"], lookup: { _ in .resolved("AA:BB:CC:00:00:09") })
        outside.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(outside.vm.lanScanInput()?.network?.gatewayMAC == nil)
    }

    @Test func rootDeviceUDNOnly() {
        let f = LANFixture()
        f.vm.apply(raw: [
            LANFixture.ssdp(usn: "uuid:AAA::upnp:rootdevice", location: "http://192.168.1.1:80/root.xml"),
            LANFixture.ssdp(usn: "uuid:BBB::urn:schemas-upnp-org:service:WANIPConnection:1", location: "http://192.168.1.1:80/wan.xml"),
            LANFixture.ssdp(usn: "uuid:CCC::upnp:rootdevice", location: "http://192.168.1.50:80/tv.xml"),
            LANFixture.ssdp(usn: "uuid:AAA", location: "http://192.168.1.1:80/root.xml"),
        ])
        #expect(f.vm.lanScanInput()?.network?.gatewayUDNs == ["uuid:AAA"])
    }

    @Test func assumedGatewayAloneIsNotSaved() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.sweep("192.168.1.1", answer: nil, assumed: true)])
        f.settle("192.168.1.1")
        #expect(f.observation("192.168.1.1")?.answered == false)
        // An open port or a MAC makes it a device that answered.
        let g = LANFixture()
        g.vm.apply(raw: [LANFixture.sweep("192.168.1.1", answer: nil, assumed: true)])
        g.settle("192.168.1.1", [DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [443], source: .portBanner)])
        #expect(g.observation("192.168.1.1")?.answered == true)
    }

    @Test func ownPhoneRowIsMarked() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.20", host: "phone.local."), LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.observation("192.168.1.20")?.isOwnPhone == true)
        #expect(f.observation("192.168.1.30")?.isOwnPhone == false)
    }

    @Test func resolvedBonjourAddressIsProofOfPresence() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.observation("192.168.1.30")?.answered == true)
        // A refused port 80 is a reply from the host too.
        let g = LANFixture()
        g.vm.apply(raw: [LANFixture.sweep("192.168.1.31", answer: .refused(port: 80))])
        #expect(g.observation("192.168.1.31")?.answered == true)
    }

    @Test func gatewayIsMarkedOnlyFromTheSystemAnswer() {
        let f = LANFixture(gateways: [])
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.1", host: "router.local.")])
        #expect(f.observation("192.168.1.1")?.isGateway == false)   // the .1 guess is not an answer
        let g = LANFixture()
        g.vm.apply(raw: [LANFixture.bonjour("192.168.1.1", host: "router.local.")])
        #expect(g.observation("192.168.1.1")?.isGateway == true)
    }

    @Test func anEmptyARPTableWithNoGatewayMACIsHidden() {
        let f = LANFixture(lookup: { _ in .missing })   // entries default to an empty table
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.vm.lanScanInput()?.macsHidden == true)
        let g = LANFixture(lookup: { _ in .missing },
                           entries: [ARPTableEntry(ipAddress: "192.168.1.40", macAddress: "a4:77:33:00:00:09", expires: 1)])
        g.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(g.vm.lanScanInput()?.macsHidden == false)   // other entries show MACs, this one is just missing
    }

    @Test func theHiddenVerdictIsDecidedOncePerScan() {
        final class Flag: @unchecked Sendable { var hidden = true }
        let flag = Flag()
        let f = LANFixture(lookup: { _ in flag.hidden ? .hidden : .resolved("aa:bb:cc:00:00:01") })
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.vm.lanScanInput()?.macsHidden == true)
        flag.hidden = false
        #expect(f.vm.lanScanInput()?.macsHidden == true)   // same scan: unchanged
        f.vm.resetForNewScan()
        f.vm.seedScanStart(f.start)
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.vm.lanScanInput()?.macsHidden == false)   // next scan decides again
    }

    private func sent(_ values: [(String, String)], ports: [Int] = [80], os: String? = nil) -> DeviceEnrichment {
        DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: os, openPorts: ports, source: .portBanner,
                         facts: values.compactMap { DeviceFact(label: $0.0, value: $0.1, source: .portBanner, port: 80) })
    }

    private func key(_ value: String) -> SSHLoginMethods.Received {
        var received = SSHLoginMethods.Received()
        (received.hostKeyType, received.hostKeySHA256) = ("ssh-ed25519", value)
        return received
    }

    @Test func aProbedRowGivesWhatItSentAndACarriedValueIsNot() {
        let f = LANFixture(), ip = "192.168.1.30", row = LANFixture.bonjour("192.168.1.30", host: "tv.local.", txt: ["md": "T1"])
        f.vm.apply(raw: [row])
        #expect(f.observation(ip)?.sent.facts == nil)
        f.settle(ip, [sent([("Title", "NAS"), ("Server", "old")], os: "Linux")], refused: [22])
        #expect(f.observation(ip)?.sent == LANLastObserved(system: "Linux", model: "T1", openPorts: [80], facts: f.vm.devices[0].facts, checkedAt: f.start))
        #expect(f.vm.devices[0].facts.count == 2)
        f.vm.resetForNewScan()
        f.vm.seedScanStart(f.start + 60)
        f.vm.apply(raw: [row])
        // The page still shows the earlier values; the record gets nothing until this scan asked.
        #expect(f.vm.devices[0].facts.count == 2 && f.observation(ip)?.sent.facts == nil)
        f.settle(ip, [sent([("Title", "NAS 2")])], refused: [22])
        #expect(f.observation(ip)?.sent.facts?.map(\.value) == ["NAS 2"])
    }

    @Test func aValueOfAnUnaskedAddressIsNotWritten() {
        let f = LANFixture(), ip = "192.168.1.30", other = "192.168.1.31"
        let row = LANFixture.bonjour(ip, host: "tv.local.")
        row.resolvedAddresses = [ip, other]
        f.vm.apply(raw: [row])
        f.settle(ip, [sent([("Title", "A")])], refused: [22])
        f.settle(other, [sent([("Server", "B")])], refused: [22])
        f.vm.resetForNewScan()
        f.vm.seedScanStart(f.start + 60)
        f.vm.apply(raw: [row])
        f.settle(ip, [sent([("Title", "A")])], refused: [22])
        #expect(Set(f.vm.devices[0].facts.map(\.value)) == ["A", "B"] && f.observation(ip)?.sent.facts?.map(\.value) == ["A"])
    }

    @Test func aLoginCheckIsSavedApartAndOutlivesScans() {
        let f = LANFixture(), ip = "192.168.1.30", row = LANFixture.bonjour("192.168.1.30", host: "tv.local.")
        let network = LANNetwork(subnet: "192.168.1.0/24")
        var records: [LANRecord] = []
        func save() -> LANLastObserved? {
            guard let o = f.observation(ip) else { return nil }
            records = LANMatcher.reconcile([o], records: records, network: network, live: [o]).records
            return records.first?.lastObserved
        }
        f.vm.apply(raw: [row])
        f.settle(ip, [sent([("Title", "NAS")])], refused: [22])
        f.vm.noteLoginCheck(key("AAA"), of: f.vm.devices[0])
        let first = save()
        #expect(first?.facts?.map(\.value) == ["NAS"] && first?.loginFacts?.map(\.value) == ["ssh-ed25519 SHA256:AAA"] && first?.loginCheckedAt != nil)
        for n in 1...2 {
            f.vm.resetForNewScan()
            f.vm.seedScanStart(f.start + Double(n) * 60)
            f.vm.apply(raw: [row])
            f.settle(ip, [sent([("Title", "NAS \(n)")])], refused: [22])
            let next = save()
            #expect(next?.facts?.map(\.value) == ["NAS \(n)"] && next?.loginFacts == first?.loginFacts && next?.loginCheckedAt == first?.loginCheckedAt)
        }
        f.vm.noteLoginCheck(key("BBB"), of: f.vm.devices[0])
        #expect(save()?.loginFacts?.map(\.value) == ["ssh-ed25519 SHA256:BBB"] && records.count == 1)
    }

    @Test func aNameIsNilWhenItIsJustTheAddress() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.sweep("192.168.1.31")])
        #expect(f.vm.devices.first?.hostname == "192.168.1.31")
        #expect(f.observation("192.168.1.31")?.name == nil)
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.observation("192.168.1.30")?.name == "tv.local.")
    }

    @Test func aUPnPNameCountsOnlyWhenFetchedThisScan() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.sweep("192.168.1.32")])
        f.vm.ingestEnrichment(ip: "192.168.1.32", enrichments: [], completesProbeSet: true, upnpName: "Living Room TV")
        #expect(f.observation("192.168.1.32")?.name == "Living Room TV")   // fetched this scan
        f.vm.resetForNewScan()
        f.vm.seedScanStart(f.start)
        f.vm.apply(raw: [LANFixture.sweep("192.168.1.32")])
        #expect(f.vm.devices.first?.hostname == "Living Room TV")   // still shown from memory
        #expect(f.observation("192.168.1.32")?.name == nil)   // but not this scan's evidence
    }

    @Test func latePassKeepsScanTime() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        let first = f.vm.lanScanInput()?.observations.first?.seenAt
        f.settle("192.168.1.30", [mac("a4:77:33:00:00:01")])
        #expect(first == f.start)
        #expect(f.vm.lanScanInput()?.observations.first?.seenAt == f.start)
    }

    @Test func networkIsNilWhenTheSubnetChangesDuringTheScan() {
        var calls = 0
        let other = LocalInterfaces.IPv4Subnet(network: 0x0A000000, prefixLength: 24)
        let f = LANFixture(subnetProvider: { calls += 1; return calls <= 1 ? LANFixture.subnet : other })
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.vm.lanScanInput()?.network == nil)
    }

    @Test func noInputBeforeAnyScan() {
        let f = LANFixture()
        f.vm.seedScanStart(nil)
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.vm.lanScanInput() == nil)
    }

    @Test func evidenceChangedFiresWhenDevicesDoNotChange() {
        let f = LANFixture()
        var count = 0
        let sub = f.vm.evidenceChanged.sink { count += 1 }
        defer { sub.cancel() }
        let rows = [LANFixture.bonjour("192.168.1.30", host: "tv.local.")]
        f.vm.apply(raw: rows)
        #expect(count == 0)   // devices changed
        f.vm.apply(raw: rows)
        #expect(count == 1)
        f.vm.scanner.isScanning = true
        f.vm.apply(raw: rows)
        #expect(count == 1)   // never while scanning
        f.vm.scanner.isScanning = false
    }

    @Test func ownPhoneMACSaysItIsNotReadable() {
        let phone = DiscoveredDevice(hostname: "phone", ipAddress: "192.168.1.20", addresses: ["192.168.1.20"])
        #expect(phone.isOwnPhone(ownKeys: ["192.168.1.20"]))
        #expect(phone.macDisplay(isOwnPhone: true) == "Not readable by iOS")
        #expect(phone.macDisplay(isOwnPhone: false) == "Unknown")
        var withMAC = phone
        withMAC.macAddress = "aa:bb:cc:dd:ee:ff"
        #expect(withMAC.macDisplay(isOwnPhone: true) == "aa:bb:cc:dd:ee:ff")
    }

    // MARK: probe snapshots

    private func banner(_ ports: [Int], certificates: [Int: TLSCertificateSummary] = [:]) -> DeviceEnrichment {
        DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: ports, source: .portBanner, certificatesByPort: certificates)
    }

    @Test func probeSnapshotHoldsThisScansPortsAndCertificates() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.observation("192.168.1.30")?.probed == nil)
        let certificate = TLSCertificateSummary(subjectCN: "tv", issuerCN: "Maker", sha256: "aa", isSelfSigned: false)
        f.settle("192.168.1.30", [banner([443, 22], certificates: [443: certificate])], refused: [80])
        #expect(f.observation("192.168.1.30")?.probed
                == LANProbeSnapshot(open: [22, 443], refused: [80], certificates: [443: LANCertificate(sha256: "aa", subject: "tv", issuer: "Maker")]))
    }

    @Test func aDeviceSettledWithoutProbingHasNoSnapshot() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "terminal.local.")])
        f.settle("192.168.1.30", [mac("a4:77:33:00:00:01")])   // what the ARP read stores
        #expect(f.observation("192.168.1.30")?.settled == true)
        #expect(f.observation("192.168.1.30")?.probed == nil)
    }

    @Test func timeoutsAreKeptApartFromRefusals() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        f.settle("192.168.1.30", refused: [80], timedOut: [22])
        #expect(f.observation("192.168.1.30")?.probed == LANProbeSnapshot(open: [], refused: [80], timedOut: [22]))
    }

    @Test func aSweepAnswerCountsForItsPort() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.sweep("192.168.1.30", answer: .refused(port: 80)), LANFixture.sweep("192.168.1.31", answer: .open(port: 80))])
        f.settle("192.168.1.30", refused: [22])
        f.settle("192.168.1.31", refused: [22, 80])
        #expect(f.observation("192.168.1.30")?.probed == LANProbeSnapshot(open: [], refused: [22, 80]))
        #expect(f.observation("192.168.1.31")?.probed == LANProbeSnapshot(open: [80], refused: [22]))
    }

    @Test func aScanBelowTheStandardLengthIsMarkedShort() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.vm.lanScanInput()?.isShort == false)
        f.vm.noteDuration(10)
        #expect(f.vm.lanScanInput()?.isShort == true)
        f.vm.noteDuration(NetworkScanViewModel.standardScanDuration)
        #expect(f.vm.lanScanInput()?.isShort == false)
        #expect(NetworkScanViewModel.standardScanDuration == WidgetScanLimits.standard.standardScan)
    }

    @Test func probeSnapshotNeverComesFromTheLastScan() {
        let f = LANFixture()
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        f.settle("192.168.1.30", [banner([22])], refused: [])
        f.vm.noteWiFi(WiFiNetwork(ssid: "Example"))
        #expect(f.vm.lanScanInput()?.wifi?.ssid == "Example")
        f.vm.resetForNewScan()
        f.vm.seedScanStart(f.start)
        f.vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        #expect(f.vm.devices.first?.openPorts == [22])   // still shown
        #expect(f.observation("192.168.1.30")?.probed == nil)
        #expect(f.vm.lanScanInput()?.wifi == nil)
    }
}
