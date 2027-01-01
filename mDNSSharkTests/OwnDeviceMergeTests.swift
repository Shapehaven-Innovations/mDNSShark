// mDNSSharkTests/OwnDeviceMergeTests.swift
import Testing
import Foundation
import UIKit
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("Device addresses and the phone's own row")
struct OwnDeviceMergeTests {

    // Own addresses are injected and probes are swallowed, so no traffic leaves the test.
    private func viewModel(own: [String]) -> NetworkScanViewModel {
        NetworkScanViewModel(ownAddresses: { own }, probe: { _, _ in })
    }

    private func viewModel(own: LocalInterfaces.OwnAddresses) -> NetworkScanViewModel {
        NetworkScanViewModel(ownAddresses: { own }, probe: { _, _ in })
    }

    // The field case: Wi-Fi en0 with the LAN IPv4, a wired en2 link to a Mac, and anpi0 with only a link-local IPv6.
    private let fieldWiFi = ["192.168.8.123", "fe80::b4:adc4:1fbe:7245%en0"]
    private var fieldPhone: LocalInterfaces.OwnAddresses {
        LocalInterfaces.OwnAddresses(primary: fieldWiFi,
                                     all: fieldWiFi + ["169.254.249.30", "fe80::14eb:e0d:cd05:4494%en2", "fe80::4cf1:16ff:fe45:e1b8%anpi0"])
    }

    private func bonjourRow(type: String, name: String, ip: String?, host: String?, port: Int = 80) -> NetworkScanner.Device {
        let row = NetworkScanner.Device(serviceName: name, serviceDomain: "local.", serviceType: type)
        row.resolvedIPAddress = ip
        row.hostName = host
        row.port = port
        row.resolveSettled = true
        return row
    }

    private func sweepRow(_ ip: String) -> NetworkScanner.Device {
        let row = NetworkScanner.Device(serviceName: ip, serviceDomain: "local", serviceType: "tcp")
        row.resolvedIPAddress = ip
        row.resolveSettled = true
        return row
    }

    private let phone = ["192.168.8.123", "fe80::aaaa%en0", "2001:db8::123"]

    @Test("the phone's own row names its maker, type and system version, and other rows do not get them")
    func ownPhoneFacts() {
        let devices = viewModel(own: phone).merge(raw: [sweepRow("192.168.8.123"), sweepRow("192.168.8.30")])
        let own = devices.first { $0.ipAddress == "192.168.8.123" }, other = devices.first { $0.ipAddress == "192.168.8.30" }
        #expect(own?.manufacturer == "Apple")
        #expect(own?.displayInferredOS == "\(UIDevice.current.systemName) \(UIDevice.current.systemVersion)")
        #expect(own?.macDisplay(isOwnPhone: true) == "Not readable by iOS")
        #expect(other?.manufacturer == nil && other?.inferredOS == nil && other?.ownModel == nil)
    }

    @Test("another iPhone that advertises only remote pairing names Apple and iOS, and says why it has no MAC")
    func otherSleepingPhone() {
        let row = bonjourRow(type: "_remotepairing._tcp", name: "x", ip: "192.168.8.40", host: "Sams-iPhone.local.", port: 49152)
        var other = viewModel(own: phone).merge(raw: [row])[0]
        #expect(other.manufacturer == "Apple" && other.deviceType == .phone && other.displayInferredOS == "iOS (likely)")
        other.isOnLocalSubnet = true
        other.probesSettled = false
        #expect(other.missingMACNote(isOwnPhone: false, macsListed: true) == nil)
        other.probesSettled = true
        #expect(other.missingMACNote(isOwnPhone: false, macsListed: true) != nil)
        #expect(other.missingMACNote(isOwnPhone: false, macsListed: false) == nil && other.missingMACNote(isOwnPhone: true, macsListed: true) == nil)
        other.macAddress = "0e:00:00:00:00:01"
        #expect(other.missingMACNote(isOwnPhone: false, macsListed: true) == nil)
    }

    @Test("a self-assigned address and a missing name are explained")
    func addressNotes() {
        let cable = DiscoveredDevice(hostname: "Mac.local", ipAddress: "169.254.10.20"), bare = DiscoveredDevice(hostname: "192.168.8.30", ipAddress: "192.168.8.30")
        #expect(cable.addressNotes(isOwnPhone: false, ownCIDRs: ["192.168.8.0/24", "169.254.0.0/16"]).first?.contains("USB cable") == true)
        #expect(cable.addressNotes(isOwnPhone: false, ownCIDRs: ["192.168.8.0/24"]).first?.contains("may not have received an address") == true)
        #expect(bare.addressNotes(isOwnPhone: false, ownCIDRs: []) == ["No device name was found, so the address is shown."])
        #expect(cable.addressNotes(isOwnPhone: true, ownCIDRs: []).isEmpty)
        #expect(DiscoveredDevice(hostname: "Mac.local", ipAddress: "192.168.8.30").addressNotes(isOwnPhone: false, ownCIDRs: []).isEmpty)
    }

    @Test("MACs count as listed only when the system's address table gave one, not when an advertisement did")
    func addressTableListsMACs() {
        let vm = viewModel(own: phone)
        func result(_ source: EnrichmentSource) -> [DeviceEnrichment] {
            [DeviceEnrichment(mac: "0e:00:00:00:00:01", manufacturer: nil, inferredOS: nil, openPorts: [], source: source)]
        }
        vm.ingestEnrichment(ip: "192.168.8.30", enrichments: result(.ouiLookup))
        #expect(!vm.arpListedMACs)
        vm.ingestEnrichment(ip: "192.168.8.30", enrichments: result(.arpTableLookup))
        #expect(vm.arpListedMACs)
    }

    @Test("a Mac keeps its maker as the OS hint, and an Android phone gets no iOS")
    func iOSHintIsForApplePhonesOnly() {
        var mac = DiscoveredDevice(hostname: "Mac.local", ipAddress: "192.168.8.41", manufacturer: "Apple", inferredOS: "Apple")
        #expect(mac.displayInferredOS == "macOS (likely)")
        mac.hostname = "Den.local"
        #expect(mac.displayInferredOS == "Apple")
        mac = DiscoveredDevice(hostname: "Android_1.local", ipAddress: "192.168.8.42")
        #expect(mac.deviceType == .phone && mac.displayInferredOS == "Android (likely)")
    }

    private func routedPhone() throws -> LocalInterfaces.OwnAddresses {
        let subnet = LocalInterfaces.IPv4Subnet(network: try #require(LocalInterfaces.ipv4Value("192.168.8.0")), prefixLength: 24)
        return LocalInterfaces.OwnAddresses(primary: phone, all: phone, ipv4Subnets: [subnet], gatewaysIPv4: ["192.168.8.1"], primarySubnet: subnet)
    }

    @Test("the router's name fills a silent device's name, type and system, and goes when the router has none")
    func routerNames() async throws {
        let own = try routedPhone()
        let vm = NetworkScanViewModel(ownAddresses: { own }, probe: { _, _ in })
        var answer = ReverseDNSPacket.Reply(names: ["iPhone-1120.lan", "phone.lan"])
        var asked: [String] = []
        vm.routerNameLookup = { ip, router in
            asked.append("\(ip) \(router)")
            return ip == "192.168.8.30" ? answer : ReverseDNSPacket.Reply(code: 3)
        }
        // The scanner's own first, empty publish arrives before the rows below.
        try await Task.sleep(for: .milliseconds(350))
        let rows = [sweepRow("192.168.8.123"), sweepRow("192.168.8.30"), sweepRow("192.168.8.31")]
        vm.apply(raw: rows)
        try await Task.sleep(for: .milliseconds(200))
        func device(_ ip: String) -> DiscoveredDevice? { vm.devices.first { $0.ipAddress == ip } }
        #expect(device("192.168.8.30")?.hostname == "iPhone-1120.lan" && device("192.168.8.30")?.deviceType == .phone)
        #expect(device("192.168.8.30")?.displayInferredOS == "iOS (likely)")
        #expect(device("192.168.8.31")?.hostname == "192.168.8.31" && device("192.168.8.31")?.displayInferredOS == nil)
        // Once per device and scan, always the router, never about this phone.
        vm.apply(raw: rows)
        try await Task.sleep(for: .milliseconds(50))
        #expect(asked.sorted() == ["192.168.8.30 192.168.8.1", "192.168.8.31 192.168.8.1"])

        let named = try #require(device("192.168.8.30"))
        #expect(named.routerNames == ["iPhone-1120.lan", "phone.lan"] && named.recognitionEvidence.values[.hostName]?.contains("phone.lan") == true)
        #expect(device("192.168.8.31")?.facts.map { "\($0.label): \($0.value)" } == ["Answer: NXDOMAIN"])

        answer = ReverseDNSPacket.Reply(wildcards: ["*.lan"], isComplete: false)
        vm.resetForNewScan()
        vm.apply(raw: rows)
        #expect(device("192.168.8.30")?.hostname == "iPhone-1120.lan")
        try await Task.sleep(for: .milliseconds(200))
        #expect(device("192.168.8.30")?.hostname == "192.168.8.30" && device("192.168.8.30")?.routerName == nil)
        let wildcard = device("192.168.8.30")
        #expect(wildcard?.facts.map(\.label) == ["Incomplete", "Wildcard"] && wildcard?.recognitionEvidence.values[.hostName] == nil)
    }

    @Test("a router that never answers is asked only a few times")
    func silentRouter() async throws {
        let own = try routedPhone()
        let vm = NetworkScanViewModel(ownAddresses: { own }, probe: { _, _ in })
        var asked = 0
        vm.routerNameLookup = { _, _ in asked += 1; return nil }
        try await Task.sleep(for: .milliseconds(350))
        let rows = (20..<60).map { sweepRow("192.168.8.\($0)") }
        vm.apply(raw: rows)
        try await Task.sleep(for: .milliseconds(200))
        #expect((4...7).contains(asked))

        // A name from the last scan goes once the router is silent, and never reaches the saved record unconfirmed.
        vm.routerNameLookup = { _, _ in ReverseDNSPacket.Reply(names: ["iPhone-7.lan"]) }
        vm.resetForNewScan()
        vm.apply(raw: rows)
        for _ in 0..<150 where !vm.devices.allSatisfy({ $0.routerName != nil }) { try await Task.sleep(for: .milliseconds(20)) }
        #expect(vm.devices.count == rows.count && vm.devices.allSatisfy { $0.routerName == "iPhone-7.lan" } && vm.freshRouterName(forAddresses: ["192.168.8.20"]) == "iPhone-7.lan")
        vm.routerNameLookup = { _, _ in nil }
        vm.resetForNewScan()
        vm.apply(raw: rows)
        #expect(vm.freshRouterName(forAddresses: ["192.168.8.20"]) == nil)
        try await Task.sleep(for: .milliseconds(200))
        #expect(vm.devices.allSatisfy { $0.routerName == nil })
    }

    @Test("the reply time of this scan is shown, and a later silent check of the ports clears it")
    func replyTime() throws {
        let own = try routedPhone()
        let vm = NetworkScanViewModel(ownAddresses: { own }, probe: { _, _ in })
        vm.apply(raw: [sweepRow("192.168.8.45")])
        func text() -> String? { vm.devices.first { $0.ipAddress == "192.168.8.45" }?.replyTimeText }
        #expect(text() == nil)
        vm.ingestEnrichment(ip: "192.168.8.45", enrichments: [], replyTime: 0.0042)
        #expect(text() == "4 ms")
        vm.ingestEnrichment(ip: "192.168.8.45", enrichments: [], completesProbeSet: false)
        #expect(text() == "4 ms")
        vm.ingestEnrichment(ip: "192.168.8.45", enrichments: [], replyTime: 0.0004)
        #expect(text() == "Under 1 ms")
        vm.ingestEnrichment(ip: "192.168.8.45", enrichments: [])
        #expect(text() == nil)
    }

    @Test("only a Samsung-made device is asked for its TV description, once per scan, and the answer names it")
    func samsungTV() async throws {
        let own = try routedPhone()
        let vm = NetworkScanViewModel(ownAddresses: { own }, probe: { _, _ in })
        var asked: [String] = []
        vm.samsungTVSend = { asked.append($0) }
        try await Task.sleep(for: .milliseconds(350))
        vm.apply(raw: [sweepRow("192.168.8.45"), sweepRow("192.168.8.46")])
        try await Task.sleep(for: .milliseconds(200))
        func maker(_ name: String) -> [DeviceEnrichment] { [DeviceEnrichment(mac: nil, manufacturer: name, inferredOS: nil, openPorts: [], source: .ouiLookup)] }
        vm.ingestEnrichment(ip: "192.168.8.45", enrichments: maker("Samsung Electronics Co.,Ltd"))
        vm.ingestEnrichment(ip: "192.168.8.46", enrichments: maker("Acme"))
        vm.ingestEnrichment(ip: "192.168.8.45", enrichments: [DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: "Tizen (Samsung)", openPorts: [], source: .samsungTV,
                                                              facts: [DeviceFact(label: "Name", value: "55\" Crystal UHD", source: .samsungTV)].compactMap { $0 })],
                            completesProbeSet: false, upnpName: "55\" Crystal UHD")
        #expect(asked == ["192.168.8.45"])
        // A renamed TV says nothing about being one in its name, and a TTL guess must not hide its system.
        vm.ingestEnrichment(ip: "192.168.8.46", enrichments: [
            DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: "Linux/Unix-like (likely)", openPorts: [], source: .ttlGuess),
            DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: "Tizen (Samsung)", openPorts: [], source: .samsungTV,
                             facts: [DeviceFact(label: "Name", value: "Living Room", source: .samsungTV)].compactMap { $0 })
        ], completesProbeSet: false, upnpName: "Living Room")
        let renamed = vm.devices.first { $0.ipAddress == "192.168.8.46" }
        #expect(renamed?.deviceType == .tv && renamed?.displayInferredOS == "Tizen (Samsung)")
        let tv = vm.devices.first { $0.ipAddress == "192.168.8.45" }
        #expect(tv?.deviceType == .tv && tv?.shownName == "55\" Crystal UHD" && tv?.displayInferredOS?.hasPrefix("Tizen (Samsung") == true)
    }

    @Test("an Android tablet or watch is never taken for an iPad")
    func androidTabletIsNotAnIPad() {
        var device = viewModel(own: phone).merge(raw: [sweepRow("192.168.8.60")])[0]
        device.routerName = "Galaxy-Tab-S9.lan"
        #expect(device.deviceType == .phone && device.displayInferredOS == "Android (likely)")
        device.routerName = "Galaxy-Watch6.lan"
        #expect(device.deviceType == .watch && device.displayInferredOS == "Wear OS (likely)")
        device.routerName = "iPad.lan"
        #expect(device.deviceType == .tablet && device.deviceIcon == "ipad")
        device.inferredOS = "Windows (likely)"
        #expect(device.displayInferredOS == "iPadOS (likely)")
    }

    @Test("what a device says outranks its maker, and a Fire TV is a TV")
    func evidenceOutranksMaker() {
        let mac = bonjourRow(type: "_airplay._tcp", name: "Den", ip: "192.168.8.50", host: "Den.local.", port: 7000)
        mac.txtRecords = ["model": "Mac16,13"]
        let tv = bonjourRow(type: "_amzn-wplay._tcp", name: "amzn.dmgr:1", ip: "192.168.8.51", host: "192-168-8-51.local.", port: 443)
        tv.txtRecords = ["n": "Den Fire TV"]
        let devices = viewModel(own: phone).merge(raw: [mac, tv])
        #expect(devices[0].inferredOS == "Apple" && devices[0].displayInferredOS == "macOS (likely)")
        #expect(devices[1].deviceType == .tv && devices[1].displayInferredOS == "Fire OS or Vega OS (likely)")
    }

    @Test("the system's own model sets the type whatever the phone is called")
    func ownPhoneType() {
        var row = DiscoveredDevice(hostname: "pocket.local", ipAddress: "192.168.8.123")
        row.inferredOS = "Linux"
        row.applyOwnPhoneFacts(model: "iPhone", os: "iOS 17.5")
        #expect(row.deviceType == .phone && row.deviceIcon == DeviceType.phone.symbol)
        #expect(row.inferredOS == "iOS 17.5")
    }

    // MARK: - addresses

    @Test("addresses lists every address of the host, IPv4 first then IPv6, raw and de-duplicated, in a stable order")
    func addressesListEveryAddressOfHost() {
        let rows = [
            bonjourRow(type: "_airplay._tcp", name: "Mac", ip: "fe80::1%en0", host: "Mac.local.", port: 7000),
            bonjourRow(type: "_ssh._tcp", name: "Mac", ip: "203.0.113.10", host: "Mac.local.", port: 22),
            bonjourRow(type: "_http._tcp", name: "Mac", ip: "169.254.46.247", host: "Mac.local.", port: 80),
            bonjourRow(type: "_raop._tcp", name: "Mac", ip: "2001:db8::7", host: "Mac.local.", port: 7000),
            bonjourRow(type: "_smb._tcp", name: "Mac", ip: "203.0.113.10", host: "Mac.local.", port: 445)
        ]

        let forward = viewModel(own: []).merge(raw: rows)
        let reversed = viewModel(own: []).merge(raw: rows.reversed())

        #expect(forward.map(\.ipAddress) == ["203.0.113.10"])
        #expect(forward[0].addresses == ["203.0.113.10", "169.254.46.247", "2001:db8::7", "fe80::1%en0"])
        #expect(reversed[0].addresses == forward[0].addresses)
    }

    @Test("a device with one address lists just that address")
    func singleAddressDevice() {
        let devices = viewModel(own: []).merge(raw: [sweepRow("203.0.113.30")])
        #expect(devices[0].addresses == ["203.0.113.30"])
    }

    @Test("addresses take part in equality so a newly seen address redraws the row")
    func addressesTakePartInEquality() {
        var a = DiscoveredDevice(hostname: "a", ipAddress: "203.0.113.30", addresses: ["203.0.113.30"])
        let b = a
        a.addresses.append("fe80::1%en0")
        #expect(a != b)
    }

    // MARK: - This device

    @Test("the phone's own row is keyed by its Wi-Fi IPv4 even when Bonjour only resolved its fe80 address, and is never hidden")
    func ownRowShowsWiFiIPv4() {
        let rdlink = bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "fe80::aaaa%en0", host: "iPhone.local.", port: 49152)

        let devices = viewModel(own: phone).merge(raw: [rdlink])

        #expect(devices.count == 1)
        #expect(devices[0].ipAddress == "192.168.8.123")
        #expect(devices[0].hostname == "iPhone.local.")
        #expect(devices[0].addresses == ["192.168.8.123", "2001:db8::123", "fe80::aaaa%en0"])
    }

    @Test("the phone's row is keyed by its LAN IPv4 even when its own 169.254 address is listed first")
    func ownRowPrefersLANIPv4OverLinkLocalFirst() {
        let rdlink = bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "fe80::aaaa%en0", host: "iPhone.local.", port: 49152)

        let devices = viewModel(own: ["169.254.3.3", "192.168.8.123", "fe80::aaaa%en0"]).merge(raw: [rdlink])

        #expect(devices.map(\.ipAddress) == ["192.168.8.123"])
        #expect(devices[0].addresses == ["192.168.8.123", "169.254.3.3", "fe80::aaaa%en0"])
    }

    @Test("matching is a set intersection: one shared IPv6 out of several is enough")
    func ownRowMatchedBySetIntersection() {
        let companion = bonjourRow(type: "_companion-link._tcp", name: "iPhone", ip: "2001:db8::123", host: "iPhone.local.", port: 49153)

        let devices = viewModel(own: phone).merge(raw: [companion])

        #expect(devices.map(\.ipAddress) == ["192.168.8.123"])
    }

    @Test("a sweep hit on the phone's IPv4 and its Bonjour row on fe80 fold into one device")
    func ownIPv4SweepAndIPv6BonjourRowFold() {
        let rows = [sweepRow("192.168.8.123"),
                    bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "fe80::aaaa%en0", host: "iPhone.local.", port: 49152)]

        let devices = viewModel(own: phone).merge(raw: rows)

        #expect(devices.count == 1)
        #expect(devices[0].ipAddress == "192.168.8.123")
        #expect(devices[0].hostname == "iPhone.local.")
        #expect(devices[0].bonjourServices.map(\.serviceType) == ["_rdlink._tcp"])
    }

    @Test("another host on a different fe80 address is left on its own address")
    func otherLinkLocalHostUntouched() {
        let other = bonjourRow(type: "_rdlink._tcp", name: "iPad", ip: "fe80::bbbb%en0", host: "iPad.local.", port: 49152)

        let devices = viewModel(own: phone).merge(raw: [other])

        #expect(devices.map(\.ipAddress) == ["fe80::bbbb%en0"])
        #expect(devices[0].addresses == ["fe80::bbbb%en0"])
    }

    @Test("on an IPv6-only network the phone's row takes its best own address rather than fe80")
    func ownRowWithoutIPv4PrefersRoutableIPv6() {
        let rdlink = bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "fe80::aaaa%en0", host: "iPhone.local.", port: 49152)

        let devices = viewModel(own: ["fe80::aaaa%en0", "2001:db8::123"]).merge(raw: [rdlink])

        #expect(devices.map(\.ipAddress) == ["2001:db8::123"])
    }

    // MARK: - Own addresses from every interface

    @Test("a Bonjour row resolved to the phone's address on a non-Wi-Fi interface still folds onto its Wi-Fi IPv4, listing every own address")
    func ownRowFoldsOnAddressFromAnotherInterface() {
        let rdlink = bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "fe80::4cf1:16ff:fe45:e1b8%anpi0", host: "iPhone.local.", port: 49152)

        let devices = viewModel(own: fieldPhone).merge(raw: [rdlink])

        #expect(devices.map(\.ipAddress) == ["192.168.8.123"])
        #expect(devices[0].hostname == "iPhone.local.")
        #expect(devices[0].addresses == ["192.168.8.123", "169.254.249.30", "fe80::14eb:e0d:cd05:4494%en2",
                                         "fe80::4cf1:16ff:fe45:e1b8%anpi0", "fe80::b4:adc4:1fbe:7245%en0"])
    }

    @Test("the phone is one row among the router and the Mac, and a sweep hit on its IPv4 folds into it")
    func ownRowIsSingleAmongOtherDevices() {
        let rows = [
            sweepRow("192.168.8.1"),
            bonjourRow(type: "_smb._tcp", name: "Mac", ip: "192.168.8.50", host: "Mac.local.", port: 445),
            bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "fe80::4cf1:16ff:fe45:e1b8%anpi0", host: "iPhone.local.", port: 49152),
            sweepRow("192.168.8.123")
        ]

        let devices = viewModel(own: fieldPhone).merge(raw: rows)

        #expect(devices.map(\.ipAddress) == ["192.168.8.1", "192.168.8.50", "192.168.8.123"])
        #expect(devices[2].hostname == "iPhone.local.")
        #expect(devices[2].bonjourServices.map(\.serviceType) == ["_rdlink._tcp"])
    }

    @Test("a zone or case difference between the resolved address and getifaddrs does not break the match; the resolved spelling is kept once")
    func zoneDifferenceDoesNotBreakMatch() {
        let rdlink = bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "FE80::AAAA%anpi0", host: "iPhone.local.", port: 49152)

        let devices = viewModel(own: ["192.168.8.123", "fe80::aaaa%en0"]).merge(raw: [rdlink])

        #expect(devices.map(\.ipAddress) == ["192.168.8.123"])
        #expect(devices[0].addresses == ["192.168.8.123", "FE80::AAAA%anpi0"])
    }

    @Test("another host on a link-local address of its own is untouched, even on the same interface as the phone's")
    func otherHostOnSameInterfaceUntouched() {
        let other = bonjourRow(type: "_rdlink._tcp", name: "iPad", ip: "fe80::bbbb%anpi0", host: "iPad.local.", port: 49152)

        let devices = viewModel(own: fieldPhone).merge(raw: [other])

        #expect(devices.map(\.ipAddress) == ["fe80::bbbb%anpi0"])
        #expect(devices[0].addresses == ["fe80::bbbb%anpi0"])
    }

    @Test("on an IPv6-only network a row matched on another interface's fe80 still shows the Wi-Fi routable IPv6")
    func ownRowIPv6OnlyMatchedOnOtherInterface() {
        let wifi = ["fe80::aaaa%en0", "2001:db8::123"]
        let own = LocalInterfaces.OwnAddresses(primary: wifi, all: wifi + ["fe80::cccc%anpi0"])
        let rdlink = bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "fe80::cccc%anpi0", host: "iPhone.local.", port: 49152)

        let devices = viewModel(own: own).merge(raw: [rdlink])

        #expect(devices.map(\.ipAddress) == ["2001:db8::123"])
        #expect(devices[0].addresses == ["2001:db8::123", "fe80::aaaa%en0", "fe80::cccc%anpi0"])
    }

    @Test("the Wi-Fi IPv4 stays the row address even when a wired interface carries a LAN IPv4 that sorts first")
    func wiFiIPv4BeatsWiredLANIPv4() {
        let own = LocalInterfaces.OwnAddresses(primary: ["192.168.8.123"], all: ["192.168.8.123", "10.0.0.5"])
        let rdlink = bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "10.0.0.5", host: "iPhone.local.", port: 49152)

        let devices = viewModel(own: own).merge(raw: [rdlink])

        #expect(devices.map(\.ipAddress) == ["192.168.8.123"])
        #expect(devices[0].addresses == ["10.0.0.5", "192.168.8.123"])
    }

    @Test("with no Wi-Fi interface, any own IPv4 is the row address")
    func noPrimaryInterfaceFallsBackToAnyOwnIPv4() {
        let own = LocalInterfaces.OwnAddresses(primary: [], all: ["fe80::cccc%en5", "169.254.249.30"])
        let rdlink = bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "fe80::cccc%en5", host: "iPhone.local.", port: 49152)

        #expect(viewModel(own: own).merge(raw: [rdlink]).map(\.ipAddress) == ["169.254.249.30"])
    }

    @Test("the phone's row keeps its UUID across merges")
    func ownRowKeepsStableID() {
        let vm = viewModel(own: phone)
        let rdlink = bonjourRow(type: "_rdlink._tcp", name: "iPhone", ip: "fe80::aaaa%en0", host: "iPhone.local.", port: 49152)

        let first = vm.merge(raw: [rdlink])
        let second = vm.merge(raw: [rdlink, sweepRow("192.168.8.123")])

        #expect(first.map(\.id) == second.map(\.id))
    }
}
