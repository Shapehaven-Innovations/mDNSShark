// mDNSSharkTests/OffNetworkProbeTests.swift
import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("Other networks: a device on another network is probed like any other, with no ARP and no ARP gate")
struct OffNetworkProbeTests {
    private final class Rec {
        var probes: [String] = []
        var fetches: [String] = []
        var wifi: [String] = []
        var lookups: [String] = []
        var triggers: [String] = []
    }

    private func viewModel(_ rec: Rec, phone: String = "10.10.30.5", network: String = "10.10.30.0") -> NetworkScanViewModel {
        let subnet = LocalInterfaces.IPv4Subnet(network: LocalInterfaces.ipv4Value(network)!, prefixLength: 24)
        let own = LocalInterfaces.OwnAddresses(primary: [phone], all: [phone], ipv4Subnets: [subnet])
        return NetworkScanViewModel(ownAddresses: { own }, probe: { ip, _ in rec.probes.append(ip) },
                                    descriptionFetch: { ip, _ in rec.fetches.append(ip) }, googleWifi: { rec.wifi.append($0) },
                                    arpLookup: { rec.lookups.append($0); return .hidden }, arpTrigger: { rec.triggers.append($0) })
    }

    private func row(type: String = "_http._tcp", name: String, ip: String, host: String, location: URL? = nil,
                     txt: [String: String]? = nil) -> NetworkScanner.Device {
        let row = NetworkScanner.Device(serviceName: name, serviceDomain: "local.", serviceType: type)
        row.resolvedIPAddress = ip
        row.hostName = host
        row.port = 80
        row.resolveSettled = true
        row.locationURL = location
        row.txtRecords = txt
        return row
    }

    @Test("a device on another network is probed once per scan with no ARP read, and reads as checked once the probes answer")
    func offNetworkIsProbed() {
        let rec = Rec()
        let vm = viewModel(rec)
        let r = row(name: "Cam", ip: "10.10.10.87", host: "cam.local.")
        vm.apply(raw: [r])
        vm.apply(raw: [r])
        #expect(rec.probes == ["10.10.10.87"])
        #expect(rec.lookups.isEmpty && rec.triggers.isEmpty)
        #expect(vm.devices.first?.probeCoverage == .pending)

        vm.ingestEnrichment(ip: "10.10.10.87", enrichments: [])
        #expect(vm.devices.first?.probeCoverage == .probed)

        vm.resetForNewScan()
        vm.apply(raw: [r])
        #expect(rec.probes == ["10.10.10.87", "10.10.10.87"])
    }

    @Test("an IPv6-only device is probed at its first private address; a device with only a public address is not checked")
    func ipv6AndPublic() {
        let rec = Rec()
        let vm = viewModel(rec)
        vm.apply(raw: [row(name: "Far", ip: "8.8.8.8", host: "far.local."),
                       row(type: "_matter._tcp", name: "T", ip: "2001:db8::1", host: "t.local."),
                       row(type: "_matter._tcp", name: "T", ip: "fe80::1%en0", host: "t.local.")])
        #expect(rec.probes == ["fe80::1%en0"])
        let coverage = Dictionary(uniqueKeysWithValues: vm.devices.map { ($0.hostname, $0.probeCoverage) })
        #expect(coverage == ["far.local.": .refused, "t.local.": .pending])
    }

    @Test("on a Wi-Fi network in the shared range 100.64.0.0/10, a device is probed like any other")
    func sharedRangeIsProbed() {
        let rec = Rec()
        let vm = viewModel(rec, phone: "100.64.250.5", network: "100.64.250.0")
        vm.apply(raw: [row(name: "Cam", ip: "100.64.250.9", host: "cam.local.")])
        #expect(rec.probes == ["100.64.250.9"])
        #expect(vm.devices.first?.probeCoverage == .pending)
    }

    @Test("on a Wi-Fi network with public addresses, a device is not checked instead of pending for good")
    func publicSubnetIsRefused() {
        let rec = Rec()
        let vm = viewModel(rec, phone: "8.8.8.5", network: "8.8.8.0")
        vm.apply(raw: [row(name: "Far", ip: "8.8.8.8", host: "far.local.")])
        #expect(rec.probes.isEmpty)
        #expect(vm.devices.first?.probeCoverage == .refused)
    }

    @Test("a device that only advertises loopback or self-assigned addresses is never probed, so the phone does not probe itself")
    func loopbackIsRefused() {
        let rec = Rec()
        let vm = viewModel(rec)
        vm.apply(raw: [row(name: "Lo4", ip: "127.0.0.1", host: "lo4.local."), row(name: "Lo6", ip: "::1", host: "lo6.local."),
                       row(name: "Self", ip: "169.254.7.7", host: "self.local.")])
        #expect(rec.probes.isEmpty)
        #expect(vm.devices.map(\.probeCoverage) == [.refused, .refused, .refused])
    }

    @Test("the description fetch and Google Wifi probe also run on another network")
    func fetchersFollow() {
        let rec = Rec()
        let vm = viewModel(rec)
        let url = URL(string: "http://10.10.10.87:49152/desc.xml")
        let a = row(type: "_googlecast._tcp", name: "Cast", ip: "10.10.10.87", host: "cast.local.")
        let b = row(type: "_googlecast._tcp", name: "Cast2", ip: "10.10.10.87", host: "cast.local.", location: url)
        _ = vm.merge(raw: [a, b])
        _ = vm.merge(raw: [a, b])
        #expect(rec.probes == ["10.10.10.87"])
        #expect(rec.fetches == ["10.10.10.87"])
        #expect(rec.wifi == ["10.10.10.87"])
    }

    @Test("a device that gains a second off-network address is not probed twice")
    func gainedAddressNotTwice() {
        let rec = Rec()
        let vm = viewModel(rec)
        let a = row(name: "UDM", ip: "10.10.50.1", host: "udm.local.")
        let b = row(type: "_ssh._tcp", name: "UDM", ip: "10.10.10.1", host: "udm.local.")
        vm.apply(raw: [a])
        vm.apply(raw: [a, b])
        #expect(rec.probes == ["10.10.50.1"])
    }

    @Test("the legend names only the colours on the map, in severity order")
    func legend() {
        func node(settled: Bool) -> TopologyNode {
            var d = device(ip: "10.10.30.9", onLocal: true)
            d.probesSettled = settled
            return TopologyNode(device: d)
        }
        #expect(TopologyView.legend(for: []).isEmpty)
        #expect(TopologyView.legend(for: [node(settled: true), node(settled: true)]) == [.noFindings])
        #expect(TopologyView.legend(for: [node(settled: true), node(settled: false)]) == [.pending, .noFindings])
    }

    // MARK: networkNote

    private func device(ip: String, onLocal: Bool?, types: [String] = [], ssdp: String? = nil) -> DiscoveredDevice {
        var d = DiscoveredDevice(hostname: "h", ipAddress: ip, bonjourServices: types.map { BonjourService(serviceType: $0, serviceName: "n", port: 1) })
        d.isOnLocalSubnet = onLocal
        d.ssdpServer = ssdp
        d.heardSSDP = ssdp != nil
        return d
    }

    @Test("networkNote: same network, probed")
    func noteSame() {
        let d = device(ip: "10.10.30.9", onLocal: true, types: ["_http._tcp"])
        #expect(d.networkNote(ownCIDRs: ["10.10.30.0/24"]) == ["Same network as this phone (10.10.30.0/24)", "Bonjour advertisement (_http._tcp)"])
    }

    @Test("networkNote: outside via Bonjour only adds the repeater note")
    func noteOutside() {
        let d = device(ip: "10.10.10.87", onLocal: false, types: ["_http._tcp"])
        let lines = d.networkNote(ownCIDRs: ["10.10.30.0/24"])
        #expect(lines.first == "Outside this phone's network (device 10.10.10.87, outside: 10.10.30.0/24)")
        #expect(lines.contains("Your router may be repeating this advertisement from another network (not confirmed)."))
        #expect(lines.last == "Probes pending")
    }

    @Test("networkNote: SSDP reply drops the repeater note, and the probes read pending, then finished")
    func noteSSDP() {
        var d = device(ip: "10.10.10.87", onLocal: false, ssdp: "Linux UPnP")
        let lines = d.networkNote(ownCIDRs: ["10.10.30.0/24"])
        #expect(lines.contains("SSDP reply"))
        #expect(!lines.contains { $0.hasPrefix("Your router") })
        #expect(lines.last == "Probes pending")
        d.probesSettled = true
        #expect(d.networkNote(ownCIDRs: ["10.10.30.0/24"]).last == "Probes finished")
    }

    @Test("networkNote: unknown network and refused probe lines")
    func noteOthers() {
        #expect(device(ip: "fd12::1", onLocal: nil).networkNote(ownCIDRs: []).first == "Network not known")
        var v6 = device(ip: "fd12::1", onLocal: nil)
        v6.probeRefused = true
        #expect(v6.networkNote(ownCIDRs: []).last == "Skipped: not a private address")
    }

    // MARK: layout and label

    @Test("layout: the gateway is the hub, off-network nodes come last, and the hub is never off-network when an on-subnet device exists")
    func layoutRules() {
        var off1 = device(ip: "10.10.10.1", onLocal: false)
        off1.isDefaultGateway = false
        let off2 = device(ip: "10.10.10.2", onLocal: false)
        let on1 = device(ip: "10.10.30.9", onLocal: true)
        var gw = device(ip: "10.10.30.1", onLocal: true)
        gw.isDefaultGateway = true
        let on2 = device(ip: "10.10.30.8", onLocal: nil)

        let withGateway = TopologyView.layout([off1, off2, on1, gw, on2])
        #expect(withGateway.hub?.id == gw.id)
        #expect(withGateway.others.map(\.id) == [on1.id, on2.id, off1.id, off2.id])

        let noGateway = TopologyView.layout([off1.withoutGateway(), off2, on1])
        #expect(noGateway.hub?.id == on1.id)
        #expect(noGateway.others.map(\.id) == [off1.id, off2.id])

        let allOff = TopologyView.layout([off2, off1.withoutGateway()])
        #expect(allOff.hub?.id == off2.id)
        #expect(TopologyView.layout([]).hub == nil)
    }

    @Test("layout: with the gateway answer unknown, an off-network .1 is not the hub while an on-subnet device exists")
    func layoutUnknownGateway() {
        let off = device(ip: "10.10.10.1", onLocal: false)
        let on = device(ip: "10.10.30.9", onLocal: true)
        #expect(off.isGateway)
        let result = TopologyView.layout([off, on])
        #expect(result.hub?.id == on.id)
        #expect(result.others.map(\.id) == [off.id])
    }

    @Test("VoiceOver label names an off-network node")
    func voiceOver() {
        let off = TopologyNode(device: device(ip: "10.10.10.87", onLocal: false))
        let on = TopologyNode(device: device(ip: "10.10.30.9", onLocal: true))
        #expect(off.accessibilityLabel.hasSuffix(", on another network"))
        #expect(!on.accessibilityLabel.contains("another network"))
    }
}

private extension DiscoveredDevice {
    /// A copy with the gateway answer known and false, so the ".1" address guess cannot make it a hub.
    func withoutGateway() -> DiscoveredDevice {
        var copy = self
        copy.isDefaultGateway = false
        return copy
    }
}
