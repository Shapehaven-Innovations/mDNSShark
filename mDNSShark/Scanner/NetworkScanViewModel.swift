// mDNSShark/Scanner/NetworkScanViewModel.swift
import Foundation
import Combine
import DeviceFingerprint
import UIKit
import os

@MainActor
final class NetworkScanViewModel: ObservableObject {
    @Published var devices: [DiscoveredDevice] = []
    /// Advertisements with no resolved device (no IP, or a host name no device carries); shown as services, never counted as devices.
    @Published var unattachedServices: [DiscoveredService] = []
    @Published var isScanning: Bool = false
    /// Devices being asked again on the user's tap, by probed address.
    @Published private var rechecking: [String: UUID] = [:]
    /// When a device was last asked again since the scan.
    @Published private(set) var recheckedAt: [UUID: Date] = [:]
    /// Devices that gave no answer when asked again, so what is shown is still from before.
    @Published private(set) var silentRechecks = Set<UUID>()
    /// Sent after the final rows are applied when a scan really ends, so listeners read the finished list.
    let scanFinished = PassthroughSubject<Void, Never>()
    /// Sent when a pass lands after the scan with no change to `devices`, so evidence only the inventory reads still gets saved.
    let evidenceChanged = PassthroughSubject<Void, Never>()
    /// When the current (or last) scan began; the inventory stamps every observation of that scan with it, late passes included.
    private(set) var scanStartedAt: Date?
    /// Test seam: stands in for the start time `beginScan` records.
    func seedScanStart(_ date: Date?) { scanStartedAt = date }
    /// Whether this scan's ARP table hides MACs, decided once per scan generation by the first inventory read.
    var arpHiddenCache: (generation: Int, hidden: Bool)?
    /// The raw rows and plan behind the last merge, so inventory observations read exactly what the rows were built from.
    private(set) var planned: (raw: [NetworkScanner.Device], plan: MergePlan)?
    /// The ARP table and its entry lifetime, read when the inventory builds observations; empty unless the real table is in use.
    var arpEntries: @Sendable () -> [ARPTableEntry]
    var arpMaxAgeSeconds = ARPTableEntry.systemMaxAge()
    /// True when something on this network answers ARP for nearly every address, so silent devices cannot be told apart.
    @Published private(set) var arpAnswersForAll = false
    /// The IPv6 neighbour table; empty unless the real tables are in use.
    var ipv6Neighbours: @Sendable () -> [ARPTableEntry] = { [] }
    /// Set by the inventory: what each row shows from its saved record. Nil leaves `DiscoveredDevice.saved` unset, so tests without an inventory stay inert.
    var savedResolver: ((UUID) -> LANOverlay)?
    /// Lets the launch gate skip its automatic first scan if the user already started one manually.
    private(set) var hasScannedAtLeastOnce = false
    /// True once the Local Network permission resolved as denied; drives the "Open Settings" banner in ContentView.
    @Published private(set) var isLocalNetworkDenied = false
    /// True once the launch Local Network check was granted; until then every foreground retries it so the system alert can never be lost.
    private(set) var launchGateSettled = false
    private(set) var launchGateInFlight = false
    /// Set when the first scan ran before permission was granted, so granting later restarts it instead of leaving it near empty.
    private var autoScanNeedsRedo = false
    /// Rows the user deleted since the last scan started; the next scan may list them again.
    private var deletedRowIDs = Set<UUID>()
    /// The current scan's own Local Network check, nil until it resolves; the widget writer reads it to keep a denied result out.
    private(set) var scanPermissionDecision: LocalNetworkPermissionGate.Decision?

    let scanner     = NetworkScanner()   // internal so tests can drive its isScanning edge
    private let localUtil   = LocalDeviceScanner()
    private let ouiDB       = OUIDatabase.shared
    private let enrichmentCoordinator = DeviceEnrichmentCoordinator()
    private var cancellables = Set<AnyCancellable>()
    // Row UUIDs keyed by identity: the host key when a device has one, else its IP, so a host keeps its UUID when its address changes.
    private var knownIDs: [String: UUID] = [:]
    /// A remembered value with the scan generation that last refreshed it, so `resetForNewScan` can forget stale ones.
    private struct Stamped<Value> {
        var value: Value
        var generation: Int
    }
    // Counts scans; entries stamped more than `rememberedScans` generations ago are dropped at the next reset.
    private(set) var scanGeneration = 0
    /// A UPnP friendly name fetched during the current scan for one of `addresses`; names remembered from earlier scans do not count.
    func freshUPnPName(forAddresses addresses: Set<String>) -> String? {
        addresses.sorted().compactMap { upnpNameByIP[$0] }.first { $0.generation == scanGeneration }?.value
    }
    func freshNetBIOSName(forAddresses addresses: Set<String>) -> String? {
        addresses.sorted().compactMap { netBIOSNameByIP[$0] }.first { $0.generation == scanGeneration }?.value
    }
    private static let rememberedScans = 3
    /// What the router's DNS answered for an address. The last scan's stays until this scan's answer, so rows do not flicker back to the address.
    private var routerReplyByIP: [String: Stamped<ReverseDNSPacket.Reply>] = [:]
    private var askedRouterNames = Set<String>()
    private var routerNameQueue: [(ip: String, router: String)] = []
    private var routerNamesInFlight = 0
    /// A name changed since the last merge. Merging once per batch keeps the list smooth on large networks.
    private var routerNamesChanged = false
    /// A name the router gave during the current scan; the last scan's may belong to a device that has left the address.
    func freshRouterName(forAddresses addresses: Set<String>) -> String? {
        addresses.sorted().compactMap { routerReplyByIP[$0] }.filter { $0.generation == scanGeneration }.lazy.compactMap(\.value.names.first).first
    }
    /// Unanswered questions in a row; a router that never answers is left alone for the rest of the scan.
    private var routerNameMisses = 0
    private static let maxRouterNameMisses = 4
    /// Asks a router (second value) for the name of an address; nil sends nothing.
    var routerNameLookup: ((String, String) async -> ReverseDNSPacket.Reply?)?
    // Maps any address seen on a host-keyed row to that host key, kept across scans so an address-only sweep or SSDP row that arrives
    // before the host's Bonjour row reuses the host's identity instead of minting a transient UUID. DHCP caveat: an address handed to
    // another device keeps the old identity until a row with a host key says otherwise, or until three scans pass without it.
    private var identityByIP: [String: Stamped<String>] = [:]
    // Raw probe results keyed by the probed address, so they survive a device's identity flipping from its IP to its host key.
    private(set) var rawEnrichmentsByIP: [String: [DeviceEnrichment]] = [:]
    // Addresses whose full probe set answered this scan, or that the coordinator would refuse; a partial result alone never settles one.
    private(set) var settledIPsThisScan = Set<String>()
    /// What the ports did in this scan's probe set, by probed address. An address that was not probed has no entry.
    private(set) var portStatesByIP: [String: PortStates] = [:]
    /// Shown until this scan's probe answers, like `carriedEnrichmentsByIP`; never counted as this scan's result.
    private var carriedPortStatesByIP: [String: Stamped<PortStates>] = [:]
    private var replyTimeByIP: [String: TimeInterval] = [:]
    /// The Wi-Fi network this scan started on, when the app may read it.
    /// Forgotten when a scan starts, so one network's answer never describes the next network's router.
    @Published private(set) var wifiThisScan: WiFiNetwork?
    /// Set by the coordinator; nil in tests, so they never read this Mac's Wi-Fi.
    var wifiProvider: (() async -> WiFiNetwork?)?
    // The previous scan's results, shown for an address until this scan's probe of it answers, so a rescan does not blank enrichment.
    private var carriedEnrichmentsByIP: [String: Stamped<[DeviceEnrichment]>] = [:]
    /// What the user's login checks received, by row, and the MACs the row had. They outlive scans and go when another MAC shows up.
    private var loginChecks: [UUID: (macs: Set<String>, facts: [DeviceFact], date: Date)] = [:]
    // UPnP friendly names by probed address, kept like `identityByIP` so a TV that is off during a rescan keeps its name for three scans.
    private var upnpNameByIP: [String: Stamped<String>] = [:]
    private var netBIOSNameByIP: [String: Stamped<String>] = [:]
    // The scanner rows last applied, so an enrichment result rebuilds the same rows instead of patching one device in place.
    private var lastRaw: [NetworkScanner.Device] = []
    // True from scan start until the scanner publishes its first rows, so a result landing meanwhile does not rebuild last scan's rows.
    var holdingUntilFirstResult = false   // internal so tests can seed the held state
    // Last scan's rows and unattached services, overlaid on this scan's results until each is re-resolved or the scan ends, so a rescan
    // repopulates in place instead of collapsing the list and regrowing it.
    private var heldDevicesByID: [UUID: DiscoveredDevice] = [:]
    private var heldServices: [DiscoveredService] = []
    // The sets below stay per IP on purpose, except that of the descriptions: each probe targets one address, and a host's new address deserves its own probe.
    // One fetch per SSDP description and scan.
    private var fetchedDescriptions = Set<URL>()
    private var unansweredDescriptions = Set<URL>()
    /// Per sender, and per address asked, since the sender of a datagram can be forged.
    static let maxDescriptions = 8
    // One Google Wifi probe per IP per scan.
    private var fetchedGoogleWifiIPs = Set<String>()
    /// Asks a Samsung-made device whether it is a TV, once per address and scan; nil sends nothing.
    var samsungTVSend: ((String) -> Void)?
    private var askedSamsungIPs = Set<String>()
    // Separate from `knownIDs` so a re-scan gives every device a fresh enrichment pass.
    private var enrichedIPsThisScan = Set<String>()
    // Addresses whose first row already shows camera evidence; only these get the connect-only camera ports scanned.
    private var cameraHintIPs = Set<String>()
    // Rows whose probes were refused because the device has no private address, so their open ports are unknown.
    private var refusedProbeIPs = Set<String>()
    // The ARP gate per probed address this scan: the table is read before any probe, fetch or Google Wifi send.
    private enum ARPGateState { case waiting, passed }
    private var arpGateByIP: [String: ARPGateState] = [:]
    // Description fetches and Google Wifi probes asked for while an address's gate waited on ARP; sent once it passes.
    private var heldDescriptionURLByIP: [String: [URL]] = [:]
    private var heldGoogleWifiIPs = Set<String>()
    // ARP waits in flight, cancelled when a new scan starts.
    private var arpGateTasks: [String: Task<Void, Never>] = [:]
    // The address probed for each row's effective address, which differs when only a later address of the group is on this phone's subnet.
    private var probeTargetByIP: [String: String] = [:]
    // ARP seam for the ARP gate; with the probe seam and no ARP seam the table reads as hidden, so tests never read this Mac's table.
    let arpLookup: @Sendable (String) -> ARPLookup
    // Stands in for the gate's one NBSTAT trigger (device test T9); with the probe seam and no trigger seam none is sent.
    private let arpTriggerOverride: ((String) async -> Void)?
    private let arpGateTiming: ARPGate.Timing
    // This device's own interface addresses, read once per scan; injectable so tests can supply them.
    let ownAddressesProvider: () -> LocalInterfaces.OwnAddresses
    private var ownAddressesThisScan: LocalInterfaces.OwnAddresses?
    // The header reads networkCIDR on every render, so the interface walk behind it runs once per scan, not per render.
    private var networkCIDRThisScan: String?
    // Test seam standing in for the enrichment coordinator's enrich(ip:locationURL:); nil means the real coordinator.
    private let probeOverride: ((String, URL?) -> Void)?
    // Test seams standing in for the SSDP description fetch and the Google Wifi probe; nil means the real coordinator.
    private let descriptionFetchOverride: ((String, URL) -> Void)?
    private let googleWifiOverride: ((String) -> Void)?
    private let logger      = Logger(subsystem: "com.mDNSShark", category: "NetworkScanViewModel")

    /// Test seam: one address list stands for both the primary interface and all interfaces.
    convenience init(ownAddresses: @escaping () -> [String], probe: ((String, URL?) -> Void)? = nil,
                     descriptionFetch: ((String, URL) -> Void)? = nil, googleWifi: ((String) -> Void)? = nil,
                     arpLookup: (@Sendable (String) -> ARPLookup)? = nil, arpTrigger: ((String) async -> Void)? = nil,
                     arpGateTiming: ARPGate.Timing = .standard) {
        self.init(ownAddresses: { LocalInterfaces.OwnAddresses(ownAddresses()) }, probe: probe,
                  descriptionFetch: descriptionFetch, googleWifi: googleWifi,
                  arpLookup: arpLookup, arpTrigger: arpTrigger, arpGateTiming: arpGateTiming)
    }

    init(ownAddresses: @escaping () -> LocalInterfaces.OwnAddresses = { LocalInterfaces.liveOwnAddresses() },
         probe: ((String, URL?) -> Void)? = nil,
         descriptionFetch: ((String, URL) -> Void)? = nil, googleWifi: ((String) -> Void)? = nil,
         arpLookup: (@Sendable (String) -> ARPLookup)? = nil, arpTrigger: ((String) async -> Void)? = nil,
         arpGateTiming: ARPGate.Timing = .standard) {
        ownAddressesProvider = ownAddresses
        descriptionFetchOverride = descriptionFetch
        googleWifiOverride = googleWifi
        if let arpLookup {
            self.arpLookup = arpLookup
            arpEntries = { [] }
        } else if probe == nil {
            let table = ARPTableProbe()
            self.arpLookup = { table.lookup(ip: $0) }
            arpEntries = { ARPTableReader.readEntries() }
            ipv6Neighbours = { ARPTableReader.readEntries(family: AF_INET6) }
        } else {
            self.arpLookup = { _ in .hidden }
            arpEntries = { [] }
        }
        arpTriggerOverride = arpTrigger
        self.arpGateTiming = arpGateTiming
        _ = GatewayMonitor.shared   // starts reading the system's default gateway before the first merge asks for it
        probeOverride = probe
        if probe == nil {
            let pacer = UDPSendPacer(minimumSpacing: .milliseconds(15))
            let coordinator = enrichmentCoordinator
            routerNameLookup = { ip, router in
                await RouterNameProbe.lookup(ip: ip, router: router, pacer: pacer) { await coordinator.noteUnreadDNS(router: router, UDPReplies.text($0, port: 53)) }
            }
            samsungTVSend = { coordinator.enrichSamsungTV(ip: $0) }
        }
        scanner.arpPlan = { [weak self] listed, assumed in MainActor.assumeIsolated { self?.arpPlan(listed: listed, assumed: assumed) } }
        // At most one merge per 250 ms while resolves stream in; the scan-ending sink below applies the final list, so nothing is lost.
        scanner.$devices
            .throttle(for: .milliseconds(250), scheduler: DispatchQueue.main, latest: true)
            .sink { [weak self] raw in self?.apply(raw: raw) }
            .store(in: &cancellables)

        scanner.$isScanning
            .receive(on: DispatchQueue.main)
            .sink { [weak self] scanning in
                guard let self else { return }
                let wasScanning = self.isScanning
                self.isScanning = scanning
                // The scan ending drops whatever it did not re-find; a restart has already set the scanner scanning again.
                // Rows added as the scan ended are applied first, so `scanFinished` listeners see them.
                if !scanning, !self.scanner.isScanning, self.holdingUntilFirstResult || !self.heldDevicesByID.isEmpty || !self.heldServices.isEmpty
                    || self.scanner.devices.count != self.lastRaw.count || self.arpAnswersForAll != self.scanner.arpAnswersForAll {
                    self.holdingUntilFirstResult = false
                    self.heldDevicesByID = [:]
                    self.heldServices = []
                    self.apply(raw: self.scanner.devices)
                }
                if Self.isScanEndEdge(wasScanning: wasScanning, scanning: scanning, scannerScanning: self.scanner.isScanning) {
                    self.scanFinished.send()
                }
            }
            .store(in: &cancellables)

        enrichmentCoordinator.results
            .receive(on: DispatchQueue.main)
            .sink { [weak self] result in
                self?.ingestEnrichment(ip: result.ip, enrichments: result.enrichments, completesProbeSet: result.completesProbeSet,
                                       upnpName: result.upnpName, netBIOSName: result.netBIOSName, portStates: result.portStates, replyTime: result.replyTime,
                                       unanswered: result.unanswered)
            }
            .store(in: &cancellables)
    }

    /// A scan shorter than this may miss devices that answer late, so change history draws no conclusion from who is absent.
    static let standardScanDuration = 25.0
    private(set) var isShortScan = false

    func startScan(duration: Double = standardScanDuration) {
        guard !scanner.isScanning else { return }
        beginScan(duration: duration)
    }

    /// Cancels any in-flight scan and starts a fresh one, so its probes use whatever route is live right now.
    func restartScan(duration: Double = standardScanDuration) {
        scanner.cancelScan()
        beginScan(duration: duration)
    }

    private func beginScan(duration: Double) {
        hasScannedAtLeastOnce = true
        scanStartedAt = Date()
        resetForNewScan()
        noteDuration(duration)
        scanPermissionDecision = nil
        let generation = scanGeneration
        scanner.scanNetwork(duration: duration)
        if let wifiProvider {
            Task {
                let wifi = await wifiProvider()
                if scanGeneration == generation { noteWiFi(wifi) }
            }
        }
        // Runs alongside the scan, never ahead of it, so a denied permission can explain the near-empty result.
        Task {
            let decision = await LocalNetworkPermissionGate.waitForDecision(timeout: 10)
            apply(permissionDecision: decision)
            if scanGeneration == generation { scanPermissionDecision = decision }
        }
    }

    /// Who answered ARP for this scan without being `listed`; nil before a scan or when the phone changed networks during it.
    private func arpPlan(listed: Set<String>, assumed: Set<String>) -> ARPRows.Plan? {
        let own = currentOwnAddresses()
        guard let scanStartedAt, ownAddressesProvider().primarySubnet == own.primarySubnet,
              let ownIPv4 = NetworkScanner.preferredAddress(from: own.primary.filter { LocalInterfaces.ipv4Value($0) != nil }) else { return nil }
        return ARPRows.plan(entries: arpEntries(), listed: listed, assumed: assumed,
                            swept: Set(LocalDeviceScanner.sweepTargets(ownIPv4: ownIPv4, subnet: own.primarySubnet)), subnet: own.primarySubnet,
                            own: Set(own.all), scanStart: scanStartedAt, maxAge: arpMaxAgeSeconds)
    }

    /// Both neighbour tables as they are now, read off the main actor because the read blocks.
    func neighbourTable() async -> NeighbourTable {
        let ipv4 = arpEntries, ipv6 = ipv6Neighbours, maxAge = arpMaxAgeSeconds
        return await Task.detached { NeighbourTable(ipv4: ipv4(), ipv6: ipv6(), maxAge: maxAge) }.value
    }

    func noteDuration(_ duration: Double) { isShortScan = duration < Self.standardScanDuration }
    func noteWiFi(_ wifi: WiFiNetwork?) { wifiThisScan = wifi }

    /// Per-scan state reset. `knownIDs` persists so rows keep their identity; remembered identities and carried enrichment persist until
    /// their address goes unseen for three whole scans, so a recycled DHCP address does not inherit a long-gone host.
    func resetForNewScan() {
        deletedRowIDs.removeAll()
        enrichmentCoordinator.cancelAll()
        rechecking.removeAll()
        recheckedAt.removeAll()
        silentRechecks.removeAll()
        enrichedIPsThisScan.removeAll()
        cameraHintIPs.removeAll()
        refusedProbeIPs.removeAll()
        for task in arpGateTasks.values { task.cancel() }
        arpGateTasks.removeAll()
        arpGateByIP.removeAll()
        probeTargetByIP.removeAll()
        heldDescriptionURLByIP.removeAll()
        heldGoogleWifiIPs.removeAll()
        fetchedDescriptions.removeAll()
        unansweredDescriptions.removeAll()
        fetchedGoogleWifiIPs.removeAll()
        askedRouterNames.removeAll()
        askedSamsungIPs.removeAll()
        routerNameQueue.removeAll()
        routerNamesInFlight = 0
        routerNamesChanged = false
        routerNameMisses = 0
        // An address whose probe set was cut short keeps the last complete result instead of a partial one that would count as probed.
        for (ip, raw) in rawEnrichmentsByIP where settledIPsThisScan.contains(ip) {
            carriedEnrichmentsByIP[ip] = Stamped(value: raw, generation: scanGeneration)
        }
        rawEnrichmentsByIP.removeAll()
        settledIPsThisScan.removeAll()
        for (ip, states) in portStatesByIP { carriedPortStatesByIP[ip] = Stamped(value: states, generation: scanGeneration) }
        portStatesByIP.removeAll()
        replyTimeByIP.removeAll()
        wifiThisScan = nil
        arpAnswersForAll = false
        scanGeneration += 1
        let oldest = scanGeneration - Self.rememberedScans
        identityByIP = identityByIP.filter { $0.value.generation >= oldest }
        upnpNameByIP = upnpNameByIP.filter { $0.value.generation >= oldest }
        netBIOSNameByIP = netBIOSNameByIP.filter { $0.value.generation >= oldest }
        carriedEnrichmentsByIP = carriedEnrichmentsByIP.filter { $0.value.generation >= oldest }
        carriedPortStatesByIP = carriedPortStatesByIP.filter { $0.value.generation >= oldest }
        routerReplyByIP = routerReplyByIP.filter { $0.value.generation >= scanGeneration - 1 }
        ownAddressesThisScan = nil
        networkCIDRThisScan = nil
        holdingUntilFirstResult = true
        heldDevicesByID = Dictionary(devices.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        heldServices = unattachedServices
    }

    func currentOwnAddresses() -> LocalInterfaces.OwnAddresses {
        if let cached = ownAddressesThisScan { return cached }
        let addresses = ownAddressesProvider()
        ownAddressesThisScan = addresses
        return addresses
    }

    /// The address of a device that gets the probes: one on this phone's subnet, else a private IPv4 reached through the router, else IPv6.
    /// Among the last two, an address already probed this scan stays the choice. An on-subnet address found later is probed as well,
    /// because only that one gives a MAC. Loopback and self-assigned addresses lead nowhere, so a device with nothing else gets none.
    private func probeAddress(ordered: [String], onSubnetIP: String?) -> String? {
        // A Wi-Fi network can hand out public addresses, which get no probe set.
        if let onSubnetIP, SSDPDescriptionFetcher.isLANLocalAddress(onSubnetIP) { return onSubnetIP }
        let local = ordered.filter { SSDPDescriptionFetcher.isLANLocalAddress($0) }
        let routed = local.filter { LocalInterfaces.ipv4Value($0) != nil && !$0.hasPrefix("169.254.") && !$0.hasPrefix("127.") }
        let candidates = routed.isEmpty ? local.filter { $0.contains(":") && $0 != "::1" } : routed
        return candidates.first { enrichedIPsThisScan.contains($0) } ?? candidates.first
    }

    /// Fires the probe set once per scan, also for a device on another network or with only IPv6. A device without any private
    /// address is refused and counts as settled instead of pending forever. `ip` is the row's effective address.
    private func dispatchProbesIfNeeded(ip: String, group: Set<String>, probeIP: String?, device: NetworkScanner.Device, asked: Set<URL>, onLocalSubnet: Bool?) {
        guard let probeIP else {
            refusedProbeIPs.insert(ip)
            settledIPsThisScan.insert(ip)
            return
        }
        // The group can gain a private address later, which lifts an earlier refusal.
        for address in group where refusedProbeIPs.remove(address) != nil { settledIPsThisScan.remove(address) }
        probeTargetByIP[ip] = probeIP
        guard enrichedIPsThisScan.insert(probeIP).inserted else { return }
        let locationURL = takeDescription(device, asked: asked, target: probeIP, pinHost: true)
        // A routed host has no ARP entry, so it skips the ARP gate and its NBSTAT trigger.
        if onLocalSubnet == false { passARPGate(ip: probeIP, locationURL: locationURL, arpMAC: nil) } else { startARPGate(ip: probeIP, locationURL: locationURL) }
    }

    /// True only for a real true to false transition with the scanner idle, not the initial seed or a restart.
    nonisolated static func isScanEndEdge(wasScanning: Bool, scanning: Bool, scannerScanning: Bool) -> Bool {
        wasScanning && !scanning && !scannerScanning
    }

    /// Match keys of this phone's own addresses, used to find its own row.
    var ownAddressMatchKeys: Set<String> { Set(currentOwnAddresses().all.map(LocalInterfaces.addressMatchKey)) }

    /// This phone's connected IPv4 networks as CIDRs, literal from the interface netmasks.
    var ownSubnetCIDRs: [String] { currentOwnAddresses().ipv4Subnets.map(\.cidr) }

    /// The default gateways' IPv4 addresses as the system reports them.
    var gatewaysIPv4: [String] { currentOwnAddresses().gatewaysIPv4 }

    /// Reads ARP before anything is sent. An entry already present passes at once, a missing one waits (bounded) on a task, and the
    /// phone's own row and IPv6 addresses (no ARP) never wait.
    private func startARPGate(ip: String, locationURL: URL?) {
        let first: ARPLookup = ip.contains(":") ? .hidden : arpLookup(ip)
        guard case .missing = first, !ownAddressMatchKeys.contains(LocalInterfaces.addressMatchKey(ip)) else {
            passARPGate(ip: ip, locationURL: locationURL, arpMAC: first.mac)
            return
        }
        arpGateByIP[ip] = .waiting
        let generation = scanGeneration
        let lookup = arpLookup, trigger = arpGateTrigger(), timing = arpGateTiming
        arpGateTasks[ip] = Task { [weak self] in
            let mac = await ARPGate.waitForMAC(ip: ip, lookup: lookup, trigger: trigger, timing: timing)
            guard !Task.isCancelled, let self, self.scanGeneration == generation else { return }
            self.arpGateTasks[ip] = nil
            self.passARPGate(ip: ip, locationURL: locationURL, arpMAC: mac)
        }
    }

    /// The NBSTAT trigger the gate sends after its wait, nil when the T9 constant turns it off or a test seam stands in for the probes.
    private func arpGateTrigger() -> ((String) async -> Void)? {
        guard ARPGate.sendsNBSTATTriggerAfterWait else { return nil }
        if let arpTriggerOverride { return arpTriggerOverride }
        guard probeOverride == nil else { return nil }
        let coordinator = enrichmentCoordinator
        return { await coordinator.arpTrigger(ip: $0) }
    }

    /// True when existing evidence says the host is a camera: its first row, a camera device type on the merged row, or its ARP MAC vendor.
    /// Hosts without it are never scanned on the connect-only camera ports.
    func cameraHint(forProbeIP ip: String, arpMAC: String?) -> Bool {
        if cameraHintIPs.contains(ip) { return true }
        if let arpMAC, let vendor = ouiDB.manufacturer(for: arpMAC), CameraHint.isCameraVendor(vendor) { return true }
        return devices.contains { ($0.ipAddress == ip || $0.addresses.contains(ip)) && $0.deviceType == .camera }
    }

    private func passARPGate(ip: String, locationURL: URL?, arpMAC: String?) {
        arpGateByIP[ip] = .passed
        if let probeOverride { probeOverride(ip, locationURL) } else { enrichmentCoordinator.enrich(ip: ip, locationURL: locationURL, arpMAC: arpMAC, cameraHint: cameraHint(forProbeIP: ip, arpMAC: arpMAC)) }
        for url in heldDescriptionURLByIP.removeValue(forKey: ip) ?? [] { sendDescriptionFetch(url) }
        if heldGoogleWifiIPs.remove(ip) != nil { sendGoogleWifi(ip: ip) }
    }

    /// True once any address of the group had its full probe set answer this scan (an all-timeout set counts) or carries last scan's.
    /// The phone's own row is no exception: only its row address is probed, so it settles when that probe set answers or is refused.
    private func probesSettled(forAddresses addresses: Set<String>) -> Bool {
        addresses.contains { settledIPsThisScan.contains($0) || carriedEnrichmentsByIP[$0] != nil }
    }

    /// A device's addresses in display order: LAN IPv4, link-local IPv4, routable IPv6, then fe80, each raw as received.
    nonisolated static func orderedAddresses(_ addresses: Set<String>) -> [String] {
        addresses.sorted(by: NetworkScanner.isAddressOrdered)
    }

    enum LaunchGateAction: Equatable { case none, scan, restart }

    struct LaunchGatePlan: Equatable {
        var settles: Bool
        var action: LaunchGateAction
        var autoScanNeedsRedo: Bool
    }

    /// What to do with a launch gate result: only a grant settles it, the first scan runs once, and a grant after an unpermitted scan restarts it.
    nonisolated static func launchGatePlan(decision: LocalNetworkPermissionGate.Decision, hasScanned: Bool, autoScanNeedsRedo: Bool) -> LaunchGatePlan {
        if decision == .granted {
            let action: LaunchGateAction = autoScanNeedsRedo ? .restart : (hasScanned ? .none : .scan)
            return LaunchGatePlan(settles: true, action: action, autoScanNeedsRedo: false)
        }
        return LaunchGatePlan(settles: false, action: hasScanned ? .none : .scan, autoScanNeedsRedo: hasScanned ? autoScanNeedsRedo : true)
    }

    /// Never starts in the background, where iOS denies the operation without showing or recording the alert (TN3179).
    nonisolated static func shouldStartLaunchGate(settled: Bool, inFlight: Bool, isActive: Bool) -> Bool {
        !settled && !inFlight && isActive
    }

    /// Runs the Local Network check and the first scan once the splash is gone and the app is active; safe to call on every foreground.
    func startLaunchGateIfNeeded(isActive: Bool) {
        guard Self.shouldStartLaunchGate(settled: launchGateSettled, inFlight: launchGateInFlight, isActive: isActive) else { return }
        launchGateInFlight = true
        Task {
            let decision = await LocalNetworkPermissionGate.waitForDecision()
            launchGateInFlight = false
            apply(permissionDecision: decision)
            let plan = Self.launchGatePlan(decision: decision, hasScanned: hasScannedAtLeastOnce, autoScanNeedsRedo: autoScanNeedsRedo)
            launchGateSettled = plan.settles
            if plan.settles { UserDefaults.standard.set(true, forKey: Self.grantedBeforeKey) }
            autoScanNeedsRedo = plan.autoScanNeedsRedo
            switch plan.action {
            case .scan:    startScan()
            case .restart: restartScan()
            case .none:    break
            }
        }
    }

    /// Set once a foreground launch gate saw a grant, so a widget scan in the background never probes for a permission never given.
    static let grantedBeforeKey = "localNetworkGrantedBefore"
    var localNetworkGrantedBefore: Bool { UserDefaults.standard.bool(forKey: Self.grantedBeforeKey) }

    /// Settles the launch gate from a background widget scan whose own check came back granted, so the next foreground does not redo it.
    func settleLaunchGateAfterBackgroundGrant() {
        launchGateSettled = true
        autoScanNeedsRedo = false
        apply(permissionDecision: .granted)
    }

    func apply(permissionDecision decision: LocalNetworkPermissionGate.Decision) {
        isLocalNetworkDenied = decision.showsDeniedBanner(current: isLocalNetworkDenied)
    }

    /// Cached once a prefix is found; "Unknown" is never cached, so a link that comes up before the first scan is still picked up.
    var networkCIDR: String {
        if let cached = networkCIDRThisScan { return cached }
        let cidr: String
        if let subnet = currentOwnAddresses().primarySubnet {
            cidr = subnet.cidr
        } else if let prefix = localUtil.getLocalIPPrefix(), !prefix.isEmpty {
            cidr = "\(prefix)0/24"
        } else { return "Unknown" }
        networkCIDRThisScan = cidr
        return cidr
    }

    /// Stores a probe result under the address it probed and rebuilds the rows; only a full probe set settles the address and retires
    /// its carried result. While the scan start still holds the previous list, the result is stored without rebuilding last scan's rows.
    func ingestEnrichment(ip: String, enrichments: [DeviceEnrichment], completesProbeSet: Bool = true, upnpName: String? = nil, netBIOSName: String? = nil,
                          portStates: PortStates? = nil, replyTime: TimeInterval? = nil, unanswered: URL? = nil) {
        if let unanswered { unansweredDescriptions.insert(unanswered) }
        if completesProbeSet, let id = rechecking[ip], portStates?.hasAnswer != true, enrichments.allSatisfy({ $0.openPorts.isEmpty }) {
            // Nothing answered, as when the device sleeps or left. That says nothing about its ports, so the earlier results stand.
            rechecking[ip] = nil
            silentRechecks.insert(id)
            rawEnrichmentsByIP[ip] = carriedEnrichmentsByIP.removeValue(forKey: ip)?.value ?? []
            settledIPsThisScan.insert(ip)
            return apply(raw: lastRaw)
        }
        if let portStates { portStatesByIP[ip] = portStates }
        if completesProbeSet { replyTimeByIP[ip] = replyTime }
        if let upnpName { upnpNameByIP[ip] = Stamped(value: upnpName, generation: scanGeneration) }
        if let netBIOSName { netBIOSNameByIP[ip] = Stamped(value: netBIOSName, generation: scanGeneration) }
        store(ip: ip, enrichments: enrichments, completesProbeSet: completesProbeSet)
        if completesProbeSet, let id = rechecking.removeValue(forKey: ip) { recheckedAt[id] = Date() }
        guard !holdingUntilFirstResult else { return }
        apply(raw: lastRaw)
    }

    /// Shows what a login check received. A new host key replaces everything from the check before; an answer without one only adds to it.
    func noteLoginCheck(_ received: SSHLoginMethods.Received, of device: DiscoveredDevice) {
        let facts = received.facts()
        guard !facts.isEmpty else { return }
        let kept = received.hostKeySHA256 == nil ? (loginChecks[device.id]?.facts ?? []).filter { old in !facts.contains { $0.hasSameQuestion(as: old) } } : []
        loginChecks[device.id] = (Self.macKeys([device.macAddress] + device.macs.map(\.value)), kept + facts, Date())
        apply(raw: lastRaw)
    }

    private static func macKeys(_ macs: [String?]) -> Set<String> { Set(macs.compactMap { $0.flatMap(LANMatcher.normalizeMAC) }) }

    /// What a login check of this row received and when, for the saved record.
    func loginCheckToSave(_ id: UUID) -> (facts: [DeviceFact], date: Date)? { loginChecks[id].map { ($0.facts, $0.date) } }

    /// Facts the rows at these addresses show that only an earlier scan received.
    func earlierFacts(forAddresses addresses: Set<String>) -> Set<DeviceFact> {
        let carried = addresses.subtracting(settledIPsThisScan).flatMap { carriedEnrichmentsByIP[$0]?.value ?? [] }
            + routerDNS(addresses.compactMap { routerReplyByIP[$0] }.filter { $0.generation != scanGeneration }.map(\.value))
        guard !carried.isEmpty else { return [] }
        let fresh = addresses.flatMap { rawEnrichmentsByIP[$0] ?? [] } + routerDNS(addresses.compactMap { routerReplyByIP[$0] }.filter { $0.generation == scanGeneration }.map(\.value))
        return Set(carried.flatMap(\.facts)).subtracting(fresh.flatMap(\.facts))
    }

    /// The login check of this row, forgotten when none of its MACs is the one it had.
    private func loginCheck(of row: DiscoveredDevice, _ stored: [DeviceEnrichment]) -> [DeviceEnrichment] {
        guard let check = loginChecks[row.id] else { return [] }
        let macs = Self.macKeys([row.macAddress] + stored.flatMap { [$0.mac] + $0.otherMACs })
        if check.macs.isEmpty { loginChecks[row.id]?.macs = macs } else if !macs.isEmpty, macs.isDisjoint(with: check.macs) {
            loginChecks[row.id] = nil
            return []
        }
        return [DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [], source: .portBanner, facts: check.facts)]
    }

    private func store(ip: String, enrichments: [DeviceEnrichment], completesProbeSet: Bool) {
        rawEnrichmentsByIP[ip, default: []].append(contentsOf: enrichments)
        if completesProbeSet {
            settledIPsThisScan.insert(ip)
            carriedEnrichmentsByIP.removeValue(forKey: ip)
        }
    }

    /// Asks one device again: the same probe set as the scan, once. Its last results stay on screen until the new ones land.
    func recheck(_ device: DiscoveredDevice) {
        guard canRecheck(device), let ip = probeTargetByIP[device.ipAddress] else { return }
        rechecking[ip] = device.id
        silentRechecks.remove(device.id)
        carriedEnrichmentsByIP[ip] = Stamped(value: rawEnrichmentsByIP[ip] ?? [], generation: scanGeneration)
        rawEnrichmentsByIP[ip] = nil
        settledIPsThisScan.remove(ip)
        if fetchedGoogleWifiIPs.contains(ip) { heldGoogleWifiIPs.insert(ip) }
        var locations: [URL] = []
        for row in lastRaw where row.resolvedIPAddress == ip && row.locationURL?.host == ip {
            if let url = row.locationURL, fetchedDescriptions.contains(url), !locations.contains(url) { locations.append(url) }
        }
        unansweredDescriptions.subtract(locations)
        heldDescriptionURLByIP[ip] = Array(locations.dropFirst())
        if device.isOnLocalSubnet == false { passARPGate(ip: ip, locationURL: locations.first, arpMAC: nil) } else { startARPGate(ip: ip, locationURL: locations.first) }
    }

    /// Only a device the finished scan has checked; during a scan it is being checked anyway.
    func canRecheck(_ device: DiscoveredDevice) -> Bool {
        !isScanning && !scanner.isScanning && !isRechecking(device) && device.probeCoverage == .probed
            && probeTargetByIP[device.ipAddress].map(settledIPsThisScan.contains) == true
    }

    func isRechecking(_ device: DiscoveredDevice) -> Bool { rechecking.values.contains(device.id) }

    /// Merges and publishes, assigning only when the result changed so SwiftUI and the assess pipeline see real changes only.
    func apply(raw: [NetworkScanner.Device]) {
        lastRaw = raw
        holdingUntilFirstResult = false
        if arpAnswersForAll != scanner.arpAnswersForAll { arpAnswersForAll = scanner.arpAnswersForAll }
        let merged = overlayingHeld(mergeScan(raw: raw), raw: raw)
        let rows = withSaved(merged.devices.filter { !deletedRowIDs.contains($0.id) })
        let devicesChanged = rows != devices
        if devicesChanged { devices = rows }
        if merged.services != unattachedServices { unattachedServices = merged.services }
        if !devicesChanged, !scanner.isScanning { evidenceChanged.send() }
    }

    /// Takes a row off every screen until the next scan starts, also when a late answer arrives.
    func deleteRow(_ id: UUID) {
        deletedRowIDs.insert(id)
        heldDevicesByID[id] = nil
        devices.removeAll { $0.id == id }
    }

    /// Sets each row's saved fields from the inventory before the rows are published; a row the inventory has not decided keeps its previous ones.
    private func withSaved(_ rows: [DiscoveredDevice]) -> [DiscoveredDevice] {
        guard let resolve = savedResolver else { return rows }
        let previous = Dictionary(devices.map { ($0.id, $0.saved) }, uniquingKeysWith: { first, _ in first })
        return rows.map { row in
            var out = row
            switch resolve(row.id) {
            case .saved(let saved): out.saved = saved
            case .none: out.saved = nil
            case .undecided: out.saved = previous[row.id] ?? nil
            }
            return out
        }
    }

    /// Re-reads the saved fields after the inventory changed, without a new merge or an evidence signal.
    func refreshSavedOverlay() {
        let rows = withSaved(devices)
        if rows != devices { devices = rows }
    }

    /// Adds last scan's rows and services that this scan has not re-resolved yet. A service whose resolve settled this scan is final
    /// (live wins, even when it failed); an unsettled one is carried. A held row this scan has not found stays whole.
    private func overlayingHeld(_ merged: ScanMerge, raw: [NetworkScanner.Device]) -> ScanMerge {
        guard !heldDevicesByID.isEmpty || !heldServices.isEmpty else { return merged }
        let settledKeys = Set(raw.filter { $0.resolveSettled && $0.serviceType.hasPrefix("_") }.map { BonjourService.key(type: $0.serviceType, name: $0.serviceName, domain: $0.serviceDomain) })
        var devices = merged.devices
        for held in heldDevicesByID.values.sorted(by: { NetworkScanner.isAddressOrdered($0.ipAddress, before: $1.ipAddress) }) {
            if let i = devices.firstIndex(where: { $0.id == held.id }) ?? devices.firstIndex(where: { $0.ipAddress == held.ipAddress }) {
                for service in held.bonjourServices where !settledKeys.contains(service.id) && !devices[i].bonjourServices.contains(where: { $0.id == service.id }) {
                    devices[i].bonjourServices.append(service)
                }
                devices[i].addresses = Self.orderedAddresses(Set(devices[i].addresses).union(held.addresses))
            } else {
                devices.append(held)
            }
        }
        devices.sort { NetworkScanner.isAddressOrdered($0.ipAddress, before: $1.ipAddress) }
        var services = merged.services
        let attachedKeys = Set(devices.flatMap(\.bonjourServices).map(\.id))
        let liveServiceIDs = Set(services.map(\.id))
        for held in heldServices where !liveServiceIDs.contains(held.id) && !attachedKeys.contains(held.id) {
            services.append(held)
        }
        services.sort { ($0.name, $0.typeLabel, $0.id) < ($1.name, $1.typeLabel, $1.id) }
        return ScanMerge(devices: devices, services: services)
    }

    /// The device rows and the advertisements that resolved to no device.
    struct ScanMerge {
        var devices: [DiscoveredDevice]
        var services: [DiscoveredService]
    }

    func merge(raw: [NetworkScanner.Device]) -> [DiscoveredDevice] { mergeScan(raw: raw).devices }

    /// The pure part of a merge: where each raw row lands and what each device row is called, grouped and identified, with no
    /// view-model state read or written. `mergeScan` turns it into rows, UUIDs, probes and identity memory.
    struct MergePlan: Equatable {
        /// Parallel to the raw rows: the device address a row lands on, nil for a row that is a service or still resolving.
        var effectiveIPByRow: [String?]
        /// Identity key per device address: a host key, a remembered host key, or the address itself.
        var identityByEffectiveIP: [String: String]
        /// Every address a device row carries, raw as received, including the phone's own on its row.
        var addressesByEffectiveIP: [String: Set<String>]
        /// Every raw Bonjour host name at a device address, the one shown first. One name in two spellings is listed once.
        var hostNamesByIP: [String: [String]]
        var hostNameByIP: [String: String] { hostNamesByIP.compactMapValues(\.first) }
        /// The display name for an address with no Bonjour host name, chosen from every row at the address by tier, not by arrival.
        var fallbackNameByIP: [String: String]
        /// Addresses seen on host-keyed rows mapped to that host key, for the cross-scan identity memory; address-keyed groups are left out.
        var hostIdentityByAddress: [String: String]
    }

    /// Plans a merge. One host's services can each resolve to a different address (LAN IPv4, self-assigned 169.254, or IPv6), so
    /// every row sharing a host key collapses onto that host's preferred address; `remembered` is the identity memory from past scans.
    nonisolated static func plan(raw: [NetworkScanner.Device], own: LocalInterfaces.OwnAddresses,
                                 remembered: [String: String], upnpNames: [String: String] = [:], netBIOSNames: [String: String] = [:],
                                 routerNames: [String: String] = [:]) -> MergePlan {
        var addressesByHost: [String: [String]] = [:]
        for device in raw {
            if let key = device.hostKey, let ip = device.resolvedIPAddress { addressesByHost[key, default: []].append(ip) }
        }
        func isLANIPv4(_ ip: String) -> Bool { !ip.contains(":") && !ip.hasPrefix("169.254.") }
        // A host-less row (sweep, SSDP) at a LAN IPv4 remembered for a host in this merge joins that host when the host's own
        // resolves carry no LAN IPv4 yet, so the host's address does not depend on which record a resolve reported first.
        let adoptedKeyByRow: [String?] = raw.map { device in
            guard device.hostKey == nil, let ip = device.resolvedIPAddress, isLANIPv4(ip), let key = remembered[ip],
                  let resolved = addressesByHost[key], !resolved.contains(where: isLANIPv4) else { return nil }
            return key
        }
        for (device, key) in zip(raw, adoptedKeyByRow) {
            if let key, let ip = device.resolvedIPAddress { addressesByHost[key, default: []].append(ip) }
        }
        let addressByHost = addressesByHost.compactMapValues { NetworkScanner.preferredAddress(from: $0) }
        let keyByRow: [String?] = zip(raw, adoptedKeyByRow).map { $0.hostKey ?? $1 }
        let hostIPs: [String?] = zip(raw, keyByRow).map { device, key in key.flatMap { addressByHost[$0] } ?? device.resolvedIPAddress }

        // This device: any group holding one of the phone's own addresses on any interface (a set intersection on zone-free keys,
        // since it has several IPv6 addresses) folds onto the phone's Wi-Fi IPv4, so it is listed under 192.168.x.y rather than an
        // fe80 address. It is never hidden.
        var rawAddressesByHostIP: [String: Set<String>] = [:]
        for (device, hostIP) in zip(raw, hostIPs) {
            guard let hostIP else { continue }
            rawAddressesByHostIP[hostIP, default: [hostIP]].formUnion(device.resolvedAddresses.union([device.resolvedIPAddress ?? hostIP]))
        }
        let ownKeys = Set(own.all.map(LocalInterfaces.addressMatchKey))
        let ownGroupIPs = Set(rawAddressesByHostIP.filter { !ownKeys.isDisjoint(with: $0.value.map(LocalInterfaces.addressMatchKey)) }.keys)
        // Display address: the primary interface's IPv4, then any own IPv4, then the primary's best address, then anything own or resolved.
        func ipv4(_ addresses: [String]) -> [String] { addresses.filter { !$0.contains(":") } }
        let thisDeviceIP: String? = ownGroupIPs.isEmpty ? nil
            : [ipv4(own.primary), ipv4(own.all), own.primary, own.all + ownGroupIPs].lazy.compactMap(NetworkScanner.preferredAddress).first
        let effectiveIPByRow: [String?] = hostIPs.map { hostIP in
            hostIP.map { ownGroupIPs.contains($0) ? (thisDeviceIP ?? $0) : $0 }
        }

        // Identity key per address group: the smallest host key at that address, else the identity last remembered for the address,
        // else the address. A key is claimed by one group only.
        var hostKeysByIP: [String: Set<String>] = [:]
        for (key, ip) in zip(keyByRow, effectiveIPByRow) {
            if let ip, let key { hostKeysByIP[ip, default: []].insert(key) }
        }
        var identityByEffectiveIP: [String: String] = [:]
        var claimed = Set<String>()
        let effectiveIPs = Set(effectiveIPByRow.compactMap { $0 }).sorted()
        for ip in effectiveIPs {
            if let key = hostKeysByIP[ip]?.sorted().first(where: { !claimed.contains($0) }) {
                identityByEffectiveIP[ip] = key
                claimed.insert(key)
            }
        }
        // Second pass, so a host key seen on a row in this merge always beats a remembered one (see the DHCP caveat on `identityByIP`).
        for ip in effectiveIPs where identityByEffectiveIP[ip] == nil {
            if let remembered = remembered[ip], !claimed.contains(remembered) {
                identityByEffectiveIP[ip] = remembered
                claimed.insert(remembered)
            } else {
                identityByEffectiveIP[ip] = ip
            }
        }
        // Probe results arrive tagged with whichever address was probed, so every address a host-keyed row carries maps to its key;
        // an address that is itself a device row keeps its own identity.
        var hostIdentityByAddress = identityByEffectiveIP.filter { $0.key != $0.value }
        var addressesByEffectiveIP: [String: Set<String>] = [:]
        for (device, ip) in zip(raw, effectiveIPByRow) {
            guard let ip else { continue }
            addressesByEffectiveIP[ip, default: [ip]].formUnion(device.resolvedAddresses.union([device.resolvedIPAddress ?? ip]))
            if let address = device.resolvedIPAddress, identityByEffectiveIP[address] == nil, hostIdentityByAddress[address] == nil,
               let identity = identityByEffectiveIP[ip], identity != ip {
                hostIdentityByAddress[address] = identity
            }
        }
        if let thisDeviceIP {
            // The phone's own addresses join its row raw; one already present under another zone spelling is not listed twice.
            var group = addressesByEffectiveIP[thisDeviceIP] ?? [thisDeviceIP]
            let present = Set(group.map(LocalInterfaces.addressMatchKey))
            group.formUnion(own.all.filter { !present.contains(LocalInterfaces.addressMatchKey($0)) })
            addressesByEffectiveIP[thisDeviceIP] = group
        }

        // The row's display name is the raw Bonjour host name as received; when rows at one IP carry different names the
        // lexicographically smallest is chosen (a selection, not a transformation) so it does not depend on resolve order.
        var hostNames: [String: Set<String>] = [:]
        for (device, ip) in zip(raw, effectiveIPByRow) {
            if let host = device.hostName, let ip { hostNames[ip, default: []].insert(host) }
        }
        let hostNamesByIP = hostNames.mapValues { names in
            var seen = Set<String?>()
            return names.sorted().filter { seen.insert(NetworkScanner.Device.normalizedHostKey($0)).inserted }
        }
        // No host name: a Bonjour instance name beats a RAOP "MAC@Name" one, which beats the UPnP friendly name, then the NetBIOS
        // computer name, then the router's name, and anything else falls back to the address (the SSDP SERVER header and a bare USN are never names). Within a tier the smallest wins, so the name never
        // depends on which row arrived first.
        var fallbackNameByIP: [String: (tier: Int, name: String)] = [:]
        func offer(_ ip: String, _ tier: Int, _ name: String) {
            if let current = fallbackNameByIP[ip], (current.tier, current.name) <= (tier, name) { return }
            fallbackNameByIP[ip] = (tier, name)
        }
        for (device, ip) in zip(raw, effectiveIPByRow) {
            guard let ip, hostNamesByIP[ip] == nil, device.serviceType.hasPrefix("_") else { continue }
            let name = device.identifier
            offer(ip, name.contains("@") ? 1 : 0, name)
        }
        for ip in Set(effectiveIPByRow.compactMap { $0 }) where hostNamesByIP[ip] == nil {
            for address in addressesByEffectiveIP[ip] ?? [ip] {
                if let name = upnpNames[address] { offer(ip, 2, name) }
                if let name = netBIOSNames[address] { offer(ip, 3, name) }
                if let name = routerNames[address] { offer(ip, 4, name) }
            }
        }
        return MergePlan(effectiveIPByRow: effectiveIPByRow, identityByEffectiveIP: identityByEffectiveIP,
                         addressesByEffectiveIP: addressesByEffectiveIP, hostNamesByIP: hostNamesByIP,
                         fallbackNameByIP: fallbackNameByIP.mapValues(\.name),
                         hostIdentityByAddress: hostIdentityByAddress)
    }

    /// Builds the device rows from the scanner's raw results. `openPorts` is never seeded from `Device.port`: that port is only
    /// advertised (Bonjour resolve or SSDP LOCATION) and stays on the service; open ports arrive solely via the enrichment sink.
    /// A row with no address of its own borrows its host's (matched by `Device.hostKey`); a row with neither is a service, not a device.
    func mergeScan(raw: [NetworkScanner.Device]) -> ScanMerge {
        // A reply that names this phone gets no row for that, which would start checks of the phone. Its sender shows it.
        let raw = raw.filter { row in row.ssdpSender == nil || row.isHeardSSDP || row.locationURL?.host.map(isThisPhone) != true }
        let own = currentOwnAddresses()
        let plan = Self.plan(raw: raw, own: own, remembered: identityByIP.mapValues(\.value),
                             upnpNames: upnpNameByIP.mapValues(\.value), netBIOSNames: netBIOSNameByIP.mapValues(\.value), routerNames: routerReplyByIP.compactMapValues(\.value.names.first))
        planned = (raw, plan)
        for (address, identity) in plan.hostIdentityByAddress {
            identityByIP[address] = Stamped(value: identity, generation: scanGeneration)
        }
        let identityByEffectiveIP = plan.identityByEffectiveIP
        let addressesByEffectiveIP = plan.addressesByEffectiveIP
        let hostNameByIP = plan.hostNameByIP
        let fallbackNameByIP = plan.fallbackNameByIP
        var byIP: [String: DiscoveredDevice] = [:]

        let descriptions = descriptionPlan(raw)
        var ssdpRows: [String: [NetworkScanner.Device]] = [:]
        for (device, ip) in zip(raw, plan.effectiveIPByRow) where device.serviceDomain == "ssdp" { if let ip { ssdpRows[ip, default: []].append(device) } }

        var services: [DiscoveredService] = []
        // Bare sweep rows go last, so a host's advertised facts do not depend on whether the sweep answered first.
        let pairs = Array(zip(raw, plan.effectiveIPByRow))
        for (device, ip) in pairs.filter({ !$0.0.isSweepRow }) + pairs.filter({ $0.0.isSweepRow }) {
            guard let ip else {
                // A Bonjour row whose resolve has not answered yet is neither a device nor a service, so it never flashes a services node.
                guard device.resolveSettled else { continue }
                // The displayed serviceType stays exactly as received.
                services.append(DiscoveredService(id: BonjourService.key(type: device.serviceType, name: device.serviceName, domain: device.serviceDomain),
                                                  name: device.friendlyName ?? device.ssdpServer ?? device.serviceName, serviceType: device.serviceType,
                                                  port: device.port, hostName: device.hostName, domain: device.serviceDomain, txtRecords: device.txtRecords ?? [:],
                                                  changedTXT: device.changedTXT, interfaces: device.interfaces, removedAt: device.removedAt))
                continue
            }
            // Port-sweep and SSDP rows carry a non-Bonjour placeholder type; only real "_x._tcp" types are services.
            let svc: BonjourService? = device.serviceType.hasPrefix("_") ? BonjourService(
                serviceType: device.serviceType,
                serviceName: device.serviceName,
                port: device.port ?? 0,
                txtRecords: device.txtRecords ?? [:], changedTXT: device.changedTXT, interfaces: device.interfaces,
                domain: device.serviceDomain, removedAt: device.removedAt
            ) : nil
            if var existing = byIP[ip] {
                // Deduped on type, name and domain: one host may advertise several services of the same type.
                if let svc, !existing.bonjourServices.contains(where: { $0.id == svc.id }) {
                    existing.bonjourServices.append(svc)
                }
                if existing.manufacturer == nil {
                    existing.manufacturer = appleManufacturer(serviceType: device.serviceType, txtRecords: device.txtRecords)
                        ?? Self.catalogVendor(serviceType: device.serviceType, txtRecords: device.txtRecords)
                }
                byIP[ip] = existing
                dispatchDescriptionFetchIfNeeded(ip: ip, device: device, asked: descriptions.asked, pinHost: existing.isOnLocalSubnet == false)
                dispatchGoogleWifiIfNeeded(ip: ip, serviceType: device.serviceType)
            } else {
                let mac = device.txtRecords?["mac"]
                var mfr = mac.flatMap { ouiDB.manufacturer(for: $0) }
                if mfr == nil, device.serviceType == "_googlecast._tcp",
                   let model = device.txtRecords?["md"], !model.isEmpty {
                    mfr = "Google"
                }
                if mfr == nil, device.serviceType == "_hap._tcp",
                   let model = device.txtRecords?["md"], model.localizedCaseInsensitiveContains("eero") {
                    mfr = "eero"
                }
                if mfr == nil { mfr = appleManufacturer(serviceType: device.serviceType, txtRecords: device.txtRecords) }
                if mfr == nil { mfr = Self.catalogVendor(serviceType: device.serviceType, txtRecords: device.txtRecords) }
                let os = Self.inferOS(serviceType: device.serviceType, manufacturer: mfr, txtRecords: device.txtRecords)
                let identity = identityByEffectiveIP[ip] ?? ip
                let group = addressesByEffectiveIP[ip] ?? [ip]
                let onLocalSubnet = LocalInterfaces.isOnLocalSubnet(addresses: Array(group), subnets: own.ipv4Subnets)
                let ordered = group.sorted(by: NetworkScanner.isAddressOrdered)
                let onSubnetIP = ordered.first { LocalInterfaces.isOnLocalSubnet(addresses: [$0], subnets: own.ipv4Subnets) == true }
                let probeIP = probeAddress(ordered: ordered, onSubnetIP: onSubnetIP)
                if CameraHint.rowLooksLikeCamera(manufacturer: mfr, serviceType: device.serviceType, serviceName: device.serviceName, txtRecords: device.txtRecords) {
                    cameraHintIPs.insert(probeIP ?? ip)
                }
                dispatchProbesIfNeeded(ip: ip, group: group, probeIP: probeIP, device: device, asked: descriptions.asked, onLocalSubnet: onLocalSubnet)
                var newDevice = DiscoveredDevice(
                    id:              stableID(forIdentity: identity, ip: ip),
                    hostname:        hostNameByIP[ip] ?? fallbackNameByIP[ip] ?? ip,
                    ipAddress:       ip,
                    macAddress:      mac,
                    manufacturer:    mfr,
                    inferredOS:      os,
                    bonjourServices: svc.map { [$0] } ?? [],
                    probesSettled:   probesSettled(forAddresses: group),
                    addresses:       Self.orderedAddresses(group)
                )
                newDevice.otherNames = Array((plan.hostNamesByIP[ip] ?? []).dropFirst())
                newDevice.replyTime = ordered.compactMap { self.replyTimeByIP[$0] }.min()
                for address in ordered {
                    if let states = portStatesByIP[address] ?? carriedPortStatesByIP[address]?.value { newDevice.portStates.merge(states) }
                }
                let routerReplies = ordered.compactMap { self.routerReplyByIP[$0]?.value }
                newDevice.routerNames = Set(routerReplies.flatMap(\.names)).sorted()
                if let onSubnetIP { askRouterName(ip: onSubnetIP, own: own) }
                newDevice.isDefaultGateway = own.gatewaysIPv4.isEmpty ? nil : !own.gatewaysIPv4.filter(group.contains).isEmpty
                newDevice.isOnLocalSubnet = onLocalSubnet
                newDevice.probeRefused = group.contains { refusedProbeIPs.contains($0) }
                // Re-merge stored raw enrichments against the fresh baseline, not a stale merged snapshot.
                var stored = enrichments(forAddresses: group)
                    + ssdpEnrichments(ssdpRows[ip] ?? [], stopped: descriptions.stopped, pinnedTo: onLocalSubnet == false ? probeIP : nil)
                stored += routerDNS(routerReplies) + loginCheck(of: newDevice, stored)
                if !stored.isEmpty {
                    let baseline = EnrichedFields(mac: newDevice.macAddress, manufacturer: newDevice.manufacturer,
                                                   inferredOS: newDevice.inferredOS, openPorts: newDevice.openPorts)
                    let merged = DeviceFingerprint.merge(existing: baseline, incoming: stored)
                    newDevice.macAddress = merged.mac
                    newDevice.manufacturer = merged.manufacturer
                    newDevice.chipMaker = merged.chipMaker
                    newDevice.inferredOS = merged.inferredOS
                    newDevice.openPorts = merged.openPorts
                    newDevice.httpRedirectByPort = merged.httpRedirectByPort
                    (newDevice.facts, newDevice.notKept) = (merged.facts, merged.notKept)
                    newDevice.certificatesByPort = merged.certificatesByPort
                    (newDevice.macs, newDevice.manufacturers, newDevice.systems) = (merged.macs, merged.manufacturers, merged.systems)
                }
                byIP[ip] = newDevice
                if let onSubnetIP, newDevice.manufacturer?.lowercased().hasPrefix("samsung") == true { askSamsungTV(ip: onSubnetIP) }
                dispatchDescriptionFetchIfNeeded(ip: ip, device: device, asked: descriptions.asked, pinHost: onLocalSubnet == false)
                dispatchGoogleWifiIfNeeded(ip: ip, serviceType: device.serviceType)
            }
        }
        let addressesWithARow = addressesByEffectiveIP.values.reduce(into: Set<String>()) { $0.formUnion($1) }
        // Sweep and SSDP evidence is gathered from every row at an address, so it does not depend on which arrived first.
        for (device, ip) in zip(raw, plan.effectiveIPByRow) {
            guard let ip, var row = byIP[ip] else { continue }
            switch device.sweepAnswer {
            case .open(let port):    row.sweepOpenPorts.insert(port)
            case .refused(let port): row.sweepRefusedPorts.insert(port)
            // The reason shows under Failed, unless the probe learned more about the port.
            case .reset(let port):   if row.portStates.failed[port] == nil { row.portStates.failed[port] = PortStates.reset }
            case nil:                break
            }
            if device.isHeardSSDP { row.heardSSDP = true }
            if !device.ssdpServers.isEmpty { row.ssdpServers = Set(row.ssdpServers + device.ssdpServers).sorted() }
            if device.isAssumed { row.isAssumedGateway = true }
            if device.answeredARP { row.answeredARP = true }
            // An address that got its own row since belongs to that row.
            let extra = device.arpAddresses.subtracting(addressesWithARow)
            if !extra.isEmpty { row.addresses = Self.orderedAddresses(extra.union(row.addresses)) }
            byIP[ip] = row
        }
        services.sort { ($0.name, $0.typeLabel, $0.id) < ($1.name, $1.typeLabel, $1.id) }
        let ownKeys = ownAddressMatchKeys, phone = UIDevice.current
        for ip in Array(byIP.keys) where byIP[ip]?.isOwnPhone(ownKeys: ownKeys) == true {
            byIP[ip]?.applyOwnPhoneFacts(model: phone.model, os: "\(phone.systemName) \(phone.systemVersion)")
        }
        let rows = Array(byIP.values).sorted { NetworkScanner.isAddressOrdered($0.ipAddress, before: $1.ipAddress) }
        logger.debug("mergeScan: raw=\(raw.count) devices=\(rows.count) services=\(services.count)")
        for row in rows {
            let names = row.bonjourServices.map(\.serviceName).joined(separator: ", ")
            logger.debug("  device ip=\(row.ipAddress) identity=\(identityByEffectiveIP[row.ipAddress] ?? row.ipAddress) uuid=\(String(row.id.uuidString.prefix(4))) icon=\(row.deviceIcon) ports=\(row.openPorts) manufacturer=\(row.manufacturer ?? "nil") services=[\(names)]")
        }
        return ScanMerge(devices: rows, services: services)
    }

    /// True once this scan read a MAC from the system's address table, which some iOS versions keep hidden.
    var arpListedMACs: Bool { rawEnrichmentsByIP.values.contains { $0.contains { $0.source == .arpTableLookup && $0.mac != nil } } }

    /// Probe results for every address in a device's group: this scan's once its probe set answered, else the carried previous
    /// scan's together with whatever partial result has arrived so far (merge is order-independent), without the values that one replaced.
    private func enrichments(forAddresses addresses: Set<String>) -> [DeviceEnrichment] {
        addresses.sorted().flatMap { ip -> [DeviceEnrichment] in
            let raw = rawEnrichmentsByIP[ip] ?? []
            return settledIPsThisScan.contains(ip) ? raw : (carriedEnrichmentsByIP[ip]?.value ?? []).map { $0.superseded(by: raw) } + raw
        }
    }

    /// True when the ports shown for a device are the ones an earlier scan found, because this scan's probe of it has not finished.
    func portsAreFromEarlierScan(_ device: DiscoveredDevice) -> Bool {
        let group = Set(device.addresses + [device.ipAddress])
        return group.isDisjoint(with: settledIPsThisScan) && group.contains { carriedEnrichmentsByIP[$0] != nil }
    }

    /// The live rows as a list to share, with the dates and names the inventory holds for them.
    func deviceListExport(inventory: LANInventory) -> DeviceListExport {
        let ownKeys = ownAddressMatchKeys, ownCIDRs = ownSubnetCIDRs
        let entries = devices.map { device in
            DeviceListExport.Entry(device: device, record: inventory.record(forRow: device.id), isThisPhone: device.isOwnPhone(ownKeys: ownKeys),
                                   portsFromEarlierScan: portsAreFromEarlierScan(device), ownCIDRs: ownCIDRs)
        }
        let cidr = networkCIDR
        return DeviceListExport(entries: entries, network: cidr == "Unknown" ? nil : cidr, scannedAt: scanStartedAt, scanRunning: isScanning)
    }

    /// The row UUID for an identity key. A device first seen by address that later gains a host key keeps its UUID, and the address key is retired.
    private func stableID(forIdentity identity: String, ip: String) -> UUID {
        if let known = knownIDs[identity] {
            // Once the host identity is known, a UUID left under the bare address is an orphan from an address-only pass.
            if identity != ip, knownIDs.removeValue(forKey: ip) != nil {
                logger.debug("stableID known: identity=\(identity) ip=\(ip) uuid=\(String(known.uuidString.prefix(4))) (orphan address key removed)")
            } else {
                logger.debug("stableID known: identity=\(identity) ip=\(ip) uuid=\(String(known.uuidString.prefix(4)))")
            }
            return known
        }
        if identity != ip, let adopted = knownIDs.removeValue(forKey: ip) {
            knownIDs[identity] = adopted
            logger.debug("stableID adopted: identity=\(identity) ip=\(ip) uuid=\(String(adopted.uuidString.prefix(4)))")
            return adopted
        }
        let fresh = UUID()
        knownIDs[identity] = fresh
        logger.debug("stableID fresh: identity=\(identity) ip=\(ip) uuid=\(String(fresh.uuidString.prefix(4)))")
        return fresh
    }

    /// The descriptions to fetch, each once and charged to the first sender with room for it, and how many were lost to the limit, by the
    /// address asked or else by sender.
    private func descriptionPlan(_ raw: [NetworkScanner.Device]) -> (asked: Set<URL>, stopped: [String: Int]) {
        var asked = Set<URL>(), perSender: [String: Int] = [:], perTarget: [String: Int] = [:], stopped: [URL: String] = [:]
        for row in raw {
            guard let url = row.locationURL, let host = url.host, host == row.resolvedIPAddress, !asked.contains(url), refusal(url) == nil else { continue }
            let sender = row.ssdpSender ?? host, target = LocalInterfaces.canonicalKey(host)
            let isFull = perTarget[target, default: 0] >= Self.maxDescriptions
            if !isFull, perSender[sender, default: 0] < Self.maxDescriptions {
                perSender[sender, default: 0] += 1
                perTarget[target, default: 0] += 1
                asked.insert(url)
                stopped[url] = nil
            } else if stopped[url] == nil { stopped[url] = isFull ? host : sender }
        }
        return (asked, Dictionary(stopped.values.map { ($0, 1) }, uniquingKeysWith: +))
    }

    private func isThisPhone(_ host: String) -> Bool {
        let key = LocalInterfaces.canonicalKey(host)
        return key == "::1" || (LocalInterfaces.ipv4Value(key) != nil && key.hasPrefix("127.")) || currentOwnAddresses().all.contains { LocalInterfaces.canonicalKey($0) == key }
    }

    /// Why a description is never asked for, nil when it can be.
    private func refusal(_ url: URL) -> String? {
        if url.host.map(isThisPhone) == true { return "the address is this phone's own" }
        guard descriptionFetchOverride == nil else { return nil }
        guard ["http", "https"].contains(url.scheme?.lowercased()) else { return "not a web address" }
        return url.host.map(SSDPDescriptionFetcher.isLANLocalAddress) == true ? nil : "not a private address"
    }

    /// What SSDP gave for one row: the replies it sent, and what became of the descriptions named for it.
    private func ssdpEnrichments(_ rows: [NetworkScanner.Device], stopped: [String: Int], pinnedTo probed: String?) -> [DeviceEnrichment] {
        guard !rows.isEmpty else { return [] }
        let heard = rows.filter(\.isHeardSSDP), more = heard.reduce(0) { $0 + $1.ssdpMore }, notKept = heard.reduce(0) { $0 + $1.ssdpNotKept }
        let lost = Set(rows.compactMap(\.resolvedIPAddress)).reduce(0) { $0 + (stopped[$1] ?? 0) }
        func incomplete(_ text: String?, _ source: EnrichmentSource = .ssdpReply, origin: String? = nil) -> DeviceFact? {
            DeviceFact(label: DeviceFact.incomplete, value: text, source: source, origin: origin)
        }
        let replies = heard.flatMap(\.ssdpFacts) + [incomplete(more > 0 ? "\(heard.count) SSDP replies kept, \(more) more" : nil),
                                                    incomplete(lost > 0 ? "Stopped after \(Self.maxDescriptions) descriptions, \(lost) more" : nil)].compactMap { $0 }
        let descriptions = rows.compactMap { row -> DeviceFact? in
            guard let sender = row.ssdpSender, let address = row.resolvedIPAddress, let url = row.locationURL, let host = url.host else { return nil }
            guard NetworkScanner.isIPAddressLiteral(host) else { return incomplete("Not asked: the host is a name, not an address", .ssdpDescription, origin: "LOCATION \(host):\(url.servicePort)") }
            if row.isHeardSSDP, isThisPhone(host) { return incomplete("Not asked: the address is this phone's own", .ssdpDescription, origin: "LOCATION \(host):\(url.servicePort)") }
            guard host == address else { return nil }
            let reason = refusal(url).map { "not asked: \($0)" } ?? (probed.map { $0 != host } == true ? "not asked: \(probed ?? "") is checked for this device" : nil)
                ?? (unansweredDescriptions.contains(url) ? "did not answer" : nil)
            return incomplete(reason.map { sender == host ? $0.prefix(1).uppercased() + $0.dropFirst() : "Named in a reply from \(sender), \($0)" }, .ssdpDescription, origin: DeviceEnrichmentCoordinator.origin(url))
        }
        return [DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [], source: .ssdpReply, facts: replies,
                                 notKept: notKept > 0 ? [.init(port: nil, source: .ssdpReply): notKept] : [:]),
                DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [], source: .ssdpDescription, facts: descriptions)]
    }

    /// The description a row names, the first time it may be fetched. A reply that names another address has a row there, which asks.
    /// With `pinHost` (a host on another network) the description must come from the one probed address.
    private func takeDescription(_ device: NetworkScanner.Device, asked: Set<URL>, target: String, pinHost: Bool) -> URL? {
        guard let url = device.locationURL, url.host == device.resolvedIPAddress, asked.contains(url), !pinHost || url.host == target,
              fetchedDescriptions.insert(url).inserted else { return nil }
        return url
    }

    /// Fetches each further description once the ARP gate has passed. The result is stored at the address asked, which can be another one
    /// of the device, so it is known what that address itself said.
    private func dispatchDescriptionFetchIfNeeded(ip: String, device: NetworkScanner.Device, asked: Set<URL>, pinHost: Bool) {
        let target = probeTargetByIP[ip] ?? ip
        guard let url = takeDescription(device, asked: asked, target: target, pinHost: pinHost) else { return }
        switch arpGateByIP[target] {
        case .waiting:         heldDescriptionURLByIP[target, default: []].append(url)
        case .passed, .none:   sendDescriptionFetch(url)
        }
    }

    private func sendDescriptionFetch(_ locationURL: URL) {
        guard let ip = locationURL.host else { return }
        if let descriptionFetchOverride { descriptionFetchOverride(ip, locationURL) } else { enrichmentCoordinator.enrichDescription(ip: ip, locationURL: locationURL) }
    }

    /// Asks the router once per scan for the name of an IPv4 address on this network. The device itself is not contacted.
    private func askRouterName(ip: String, own: LocalInterfaces.OwnAddresses) {
        guard routerNameLookup != nil, !ip.contains(":"), !own.all.contains(ip), routerNameMisses < Self.maxRouterNameMisses,
              let router = own.gatewaysIPv4.first(where: { LocalInterfaces.isOnLocalSubnet(addresses: [$0], subnets: own.ipv4Subnets) == true }),
              askedRouterNames.insert(ip).inserted else { return }
        routerNameQueue.append((ip, router))
        sendRouterNameQuestions()
    }

    /// A few questions at a time, so a silent router is noticed before the whole list was sent.
    private func sendRouterNameQuestions() {
        guard let routerNameLookup else { return }
        let generation = scanGeneration
        while routerNamesInFlight < Self.maxRouterNameMisses, !routerNameQueue.isEmpty {
            let (ip, router) = routerNameQueue.removeFirst()
            routerNamesInFlight += 1
            Task {
                let answer = await routerNameLookup(ip, router)
                guard scanGeneration == generation else { return }
                routerNamesInFlight -= 1
                noteRouterName(answer, ip: ip)
                sendRouterNameQuestions()
                guard routerNamesInFlight == 0, routerNamesChanged else { return }
                routerNamesChanged = false
                apply(raw: lastRaw)
            }
        }
    }

    private func noteRouterName(_ reply: ReverseDNSPacket.Reply?, ip: String) {
        guard let reply else {
            routerNameMisses += 1
            guard routerNameMisses == Self.maxRouterNameMisses else { return }
            // Nothing can confirm the last scan's names any more, so they go.
            routerNameQueue.removeAll()
            let count = routerReplyByIP.count
            routerReplyByIP = routerReplyByIP.filter { $0.value.generation == scanGeneration }
            if routerReplyByIP.count != count { routerNamesChanged = true }
            return
        }
        routerNameMisses = 0
        if routerReplyByIP[ip]?.value != reply { routerNamesChanged = true }
        routerReplyByIP[ip] = Stamped(value: reply, generation: scanGeneration)
    }

    /// What the router's DNS said about these addresses, beside the names.
    private func routerDNS(_ replies: [ReverseDNSPacket.Reply]) -> [DeviceEnrichment] {
        func fact(_ label: String, _ value: String?) -> DeviceFact? { DeviceFact(label: label, value: value, source: .reverseDNS) }
        let facts = replies.flatMap { reply in
            [fact(DeviceFact.incomplete, reply.isComplete ? nil : "Ends early"), fact("Answer", reply.code != 0 || (reply.names + reply.wildcards).isEmpty ? reply.codeText : nil)] + reply.wildcards.map { fact("Wildcard", $0) }
                + reply.records.map { fact($0.typeText, "\($0.text.isEmpty ? "(empty)" : $0.text), for \($0.owner), TTL \($0.ttl)") }
        }.compactMap { $0 }
        return facts.isEmpty ? [] : [DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [], source: .reverseDNS, facts: facts)]
    }

    /// Waits for the address's ARP gate like every other probe; the merge after the gate passes asks again.
    private func askSamsungTV(ip: String) {
        guard let samsungTVSend, !ip.contains(":"), arpGateByIP[probeTargetByIP[ip] ?? ip] == .passed, askedSamsungIPs.insert(ip).inserted else { return }
        samsungTVSend(ip)
    }

    /// Fires the Google Wifi probe only for hosts that advertise `_googlecast._tcp`, never blindly, and only once the ARP gate has passed.
    private func dispatchGoogleWifiIfNeeded(ip: String, serviceType: String) {
        guard serviceType == "_googlecast._tcp", !fetchedGoogleWifiIPs.contains(ip) else { return }
        fetchedGoogleWifiIPs.insert(ip)
        let target = probeTargetByIP[ip] ?? ip
        switch arpGateByIP[target] {
        case .waiting:         heldGoogleWifiIPs.insert(target)
        case .passed, .none:   sendGoogleWifi(ip: target)
        }
    }

    private func sendGoogleWifi(ip: String) {
        if let googleWifiOverride { googleWifiOverride(ip) } else { enrichmentCoordinator.enrichGoogleWifi(ip: ip) }
    }

    /// A vendor read from a service's own non-empty TXT claim when the catalog names a key for the type; nil otherwise, so the OUI lookup can still fill it.
    nonisolated static func catalogVendor(serviceType: String, txtRecords: [String: String]?) -> String? {
        let type = serviceType.hasSuffix(".") ? String(serviceType.dropLast()) : serviceType
        guard let key = BonjourTypeCatalog.vendorTXTKeys[type], let value = txtRecords?[key], !value.isEmpty else { return nil }
        return value
    }

    /// AirPlay/RAOP advertise the hardware model ("model" / "am", e.g. "MacBookPro16,2"). Only those rows are
    /// trusted: NAS boxes put fake Mac models in `_device-info._tcp`, and the service types alone are used by third-party speakers and TVs.
    private func appleManufacturer(serviceType: String, txtRecords: [String: String]?) -> String? {
        // Continuity services no third-party device is known to advertise.
        if ["_rdlink._tcp", "_companion-link._tcp", "_remotepairing._tcp"].contains(serviceType) { return "Apple" }
        guard serviceType == "_airplay._tcp" || serviceType == "_raop._tcp",
              let model = txtRecords?["model"] ?? txtRecords?["am"] else { return nil }
        let applePrefixes = ["Mac", "iMac", "iPhone", "iPad", "iPod", "AppleTV", "AudioAccessory", "AirPort", "Watch", "RealityDevice"]
        return applePrefixes.contains(where: { model.hasPrefix($0) }) ? "Apple" : nil
    }

    nonisolated static func inferOS(serviceType: String, manufacturer: String?, txtRecords: [String: String]? = nil) -> String? {
        // Only Apple-exclusive types: AirPlay, RAOP, DAAP and device-info are also used by Sonos, Samsung TVs and NAS boxes.
        let appleServices: Set<String> = ["_apple-mobdev2._tcp", "_airdrop._tcp"]
        if appleServices.contains(serviceType) { return "Apple" }
        if serviceType == "_googlecast._tcp",
           let model = txtRecords?["md"], !model.isEmpty,
           model.contains("Nest Wifi") || model.contains("Google Wifi") {
            return model
        }
        // HomeKit alone is too generic; require the HAP "md" model name to mention eero.
        if serviceType == "_hap._tcp",
           let model = txtRecords?["md"], model.localizedCaseInsensitiveContains("eero") {
            return "eero"
        }
        if let mfr = manufacturer {
            if mfr.contains("Apple")     { return "Apple" }
            // IEEE lists one Microsoft block in capitals.
            if mfr.localizedCaseInsensitiveContains("Microsoft") { return "Windows" }
            if mfr.contains("Raspberry") { return "Linux" }
        }
        return nil
    }
}
