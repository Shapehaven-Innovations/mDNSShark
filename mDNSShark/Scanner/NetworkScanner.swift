//NetworkScanner.swift

import SwiftUI
import Network
import Combine
import CoreFoundation
import os
import Darwin
import DeviceFingerprint

// MARK: - NetworkScanner
class NetworkScanner: NSObject, ObservableObject, NetServiceDelegate {
    @Published var devices: [Device] = []
    // Logs every transition with seconds since scan start, to debug reports of the Scan button re-enabling early.
    @Published var isScanning: Bool = false {
        didSet {
            guard oldValue != isScanning else { return }
            let now = Date()
            if isScanning { scanStartedAt = now }
            let sinceStart = scanStartedAt.map { now.timeIntervalSince($0) } ?? 0
            logger.debug("isScanning -> \(self.isScanning) at \(now.timeIntervalSince1970, format: .fixed(precision: 3)) (\(sinceStart, format: .fixed(precision: 2))s since scan start)")
        }
    }
    private var scanStartedAt: Date?

    // List of service types to search for
    static let serviceTypes: [String] = baseServiceTypes + BonjourTypeCatalog.browseTypes.filter { !baseServiceTypes.contains($0) }

    private static let baseServiceTypes: [String] = [
        // MARK: - Common Services
        "_http._tcp",
        "_https._tcp",
        "_ftp._tcp",
        "_ssh._tcp",
        "_telnet._tcp",
        "_smb._tcp",
        "_afpovertcp._tcp",
        "_nfs._tcp",
        "_workstation._tcp",

        // MARK: - Apple / macOS / iOS Services
        "_airdrop._tcp",
        "_airplay._tcp",
        "_apple-mobdev2._tcp",
        "_adisk._tcp",
        "_time-machine._tcp",
        "_airport._tcp",
        "_device-info._tcp",
        "_companion-link._tcp",
        "_rdlink._tcp",
        "_sleep-proxy._udp",

        // MARK: - Printing & Scanning
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_pdl-datastream._tcp",
        "_scanner._tcp",

        // MARK: - Media & Streaming
        "_raop._tcp",
        "_daap._tcp",
        "_dacp._tcp",
        "_spotify-connect._tcp",
        "_googlecast._tcp",

        // MARK: - File Sharing & Sync
        "_bluetoothd2._tcp",
        "_btsync._tcp",
        "_distcc._tcp",
        "_webdav._tcp",

        // MARK: - Remote Screen / Management
        "_rfb._tcp",
        "_remotemanagement._tcp",

        // MARK: - IoT / HomeKit / Presence
        "_hap._tcp",
        "_presence._tcp",
        "_mqtt._tcp",
        "_coap._udp",
        "_peertalk._tcp",

        // MARK: - Security & Other
        "_time._udp",
        "_timedate._udp",
        "_tcpchat._tcp",
        "_acp-sync._tcp",

        // MARK: - Newly Added (Wireless / Common)
        "_touch-able._tcp",
        "_airpod._tcp",
        "_teamviewer._tcp",
        "_vnc._tcp",
        "_sftp-ssh._tcp",
        "_octoprint._tcp",
        "_xbmc-jsonrpc._tcp",
        "_plexmediasvr._tcp"
    ]
    
    // Dedicated queue for Bonjour browser tasks.
    private let bonjourQueue = DispatchQueue(label: "com.mDNSShark.bonjourQueue")
    
    private var bonjourBrowsers: [NWBrowser] = []
    private var serviceToDeviceId: [ObjectIdentifier: UUID] = [:]
    // Strong references for in-flight resolves: NetService.schedule(in:forMode:) does not retain it, so without this it is deallocated mid-resolve.
    // Held until netServiceDidStop or didNotResolve, because the resolve keeps reporting addresses until its timeout.
    private var activeNetServices: [ObjectIdentifier: NetService] = [:]
    // Services whose DNS-SD fallback already started, so a second address-less callback does not start another.
    private var fallbackStarted = Set<ObjectIdentifier>()
    
    // Logger
    private let logger = Logger(subsystem: "com.mDNSShark", category: "NetworkScanner")
    
    // Instance of the local subnet scanner.
    private let localScanner = LocalDeviceScanner()
    private var cancellables = Set<AnyCancellable>()
    /// True once a scan ran its full time; false before the first scan, during one and after a cancelled one.
    private(set) var lastScanCompleted = false
    // Held so cancelScan() can stop the pending end-of-scan block from ending a restarted scan early.
    private var scanEndWorkItem: DispatchWorkItem?
    /// Bumped by `scanNetwork` and `cancelScan`; anything an earlier scan queued carries an old value and is dropped. Main queue only.
    private(set) var scanToken = 0
    /// Runs one subnet sweep and completes on the main queue; a seam so tests decide when the result lands.
    lazy var sweep: (@escaping (SweepResult) -> Void) -> Void = { [localScanner] completion in
        localScanner.scanLocalSubnet(port: NWEndpoint.Port(rawValue: 80)!, completion: completion)
    }
    /// Starts one scan's Bonjour browsers and SSDP search; a seam so tests send nothing on the network.
    lazy var discover: (TimeInterval, Int) -> Void = { [weak self] duration, token in
        self?.startDiscovery(duration: duration, token: token)
    }
    /// Asks for a host's IPv4 over Wi-Fi only and completes on the main queue; a seam so tests send nothing on the network.
    lazy var wifiLookup: (String, @escaping (String?) -> Void) -> Void = { host, completion in
        guard let index = LocalInterfaces.wifiIndex() else { return completion(nil) }
        DNSServiceResolver.lanIPv4(host: host, interfaceIndex: index, completion: completion)
    }
    /// Plans the rows for devices that only answered ARP, from every listed address and the assumed ones; nil when nothing can be read.
    var arpPlan: ((_ listed: Set<String>, _ assumed: Set<String>) -> ARPRows.Plan?)?
    /// Set when the last read showed something answering ARP for nearly every address.
    private(set) var arpAnswersForAll = false
    /// A device that left needs up to 7 s after the sweep to lose its entry, so the table is not read earlier.
    private static let arpReadDelay = 12.0
    /// Hosts already asked for over Wi-Fi in this scan, by host key. Main queue only.
    private var wifiLookupStarted = Set<String>()
    // Held so cancelScan() can close the previous scan's SSDP socket instead of leaving it listening.
    private var ssdpSource: DispatchSourceRead?

    // A device discovered on the network.
    class Device: ObservableObject, Identifiable {
        let id = UUID()
        let serviceName: String
        let serviceDomain: String
        let serviceType: String

        @Published var resolvedIPAddress: String? = nil
        /// Every address a resolve has reported for this row, so the device lists all of them whatever order the callbacks arrive in.
        var resolvedAddresses: Set<String> = []
        @Published var friendlyName: String? = nil
        @Published var port: Int? = nil
        @Published var txtRecords: [String: String]? = nil
        /// The TXT record of the browse result, and that of the resolve, which wins per key.
        private(set) var browseTXT: [String: String]?
        var resolvedTXT: [String: String]? { didSet { mergeTXT() } }
        /// Browse values that differ from the resolved ones.
        var changedTXT: [String: String] { (browseTXT ?? [:]).filter { key, value in resolvedTXT?[key].map { $0 != value } ?? false } }
        var interfaces: [String] = []
        /// When the service went away during this scan.
        var removedAt: Date?
        @Published var locationURL: URL? = nil
        /// Host name as received (e.g. "Users-MacBook-Pro.local."), kept for display. Set by a Bonjour resolve, the fallback resolver or an SSDP DNS-named LOCATION.
        var hostName: String? {
            didSet { hostKey = Self.normalizedHostKey(hostName) }
        }
        /// `hostName` lowercased with one trailing dot stripped: the identity shared by every service one host advertises.
        private(set) var hostKey: String?
        /// False until the resolve answered (address, host-only fallback, or failure); sweep and SSDP rows are born settled.
        var resolveSettled = false
        /// True for a sweep row listed as the gateway or `.1` guess although it did not answer.
        var isAssumed = false
        /// The SSDP `USN` header as received, set on SSDP rows; the inventory reads it to find the router's root device.
        var usn: String?
        /// Who sent the SSDP reply behind this row.
        var ssdpSender: String?
        /// The headers of the reply, repeats joined; nil on a row that a reply only named.
        var ssdpHead: HTTPBannerParser.Head? { didSet { ssdpFacts = ssdpHead?.ssdpFacts ?? [] } }
        /// The reply as shown, made once because rows are merged several times a second.
        var ssdpFacts: [DeviceFact] = []
        /// On a sender's first row: the replies past the limit. On any row: the header lines past theirs.
        var ssdpMore = 0, ssdpNotKept = 0
        /// False on a row at an address or name that another device's reply only named.
        var isHeardSSDP: Bool { serviceDomain == "ssdp" && (ssdpSender == nil || ssdpSender == resolvedIPAddress) }
        var ssdpServers: [String] { ssdpHead?.all("server") ?? [ssdpServer].compactMap { $0 } }
        /// True when the address answered ARP and had no row, or only an assumed one, until then.
        var answeredARP = false
        /// Further addresses with this device's MAC that only answered ARP. They are shown and not checked.
        var arpAddresses: Set<String> = []
        /// How this address answered the sweep's connection check, nil when it gave no answer or has not been asked.
        var sweepAnswer: SweepAnswer?

        /// Takes what a browse result says; false when none of it is new.
        @discardableResult
        func noteBrowse(txt: Data?, interfaces names: [String]) -> Bool {
            let txt = NetworkScanner.txtRecords(from: txt) ?? [:], added = names.filter { !interfaces.contains($0) }
            let isNew = !txt.isEmpty && txt != browseTXT
            guard isNew || !added.isEmpty || removedAt != nil else { return false }
            interfaces = (interfaces + added).sorted()
            removedAt = nil
            if isNew { browseTXT = txt; mergeTXT() }
            return true
        }

        private func mergeTXT() {
            txtRecords = (browseTXT ?? [:]).merging(resolvedTXT ?? [:]) { $1 }
            if let name = ["fn", "n"].lazy.compactMap({ self.txtRecords?[$0] }).first(where: { !$0.isEmpty }) { friendlyName = name }
        }

        static func normalizedHostKey(_ host: String?) -> String? {
            guard let lowered = host?.lowercased(), !lowered.isEmpty else { return nil }
            let key = lowered.hasSuffix(".") ? String(lowered.dropLast()) : lowered
            return key.isEmpty ? nil : key
        }
        
        /// The SSDP `SERVER` header (OS and product tokens, not a name), kept only to show as a literal field.
        var ssdpServer: String?

        var identifier: String { friendlyName ?? serviceName }
        /// True for a row the subnet sweep listed, which carries a placeholder type and nothing the host advertised.
        var isSweepRow: Bool { serviceType == "tcp" }
        
        init(serviceName: String, serviceDomain: String, serviceType: String) {
            self.serviceName = serviceName
            self.serviceDomain = serviceDomain
            self.serviceType = serviceType
        }
    }
    
    // MARK: - Public Scanning Method
    /// Starts a network scan with the given duration.
    func scanNetwork(duration: TimeInterval = 25.0) {
        guard !isScanning else {
            logger.debug("Scan already in progress.")
            return
        }
        // Cancel any existing browsers and clear previous results.
        for browser in bonjourBrowsers { browser.cancel() }
        bonjourBrowsers.removeAll()
        devices.removeAll()
        lastScanCompleted = false
        arpAnswersForAll = false
        isScanning = true
        stopActiveResolves()
        scanToken += 1
        let token = scanToken
        logger.info("Starting network scan for service types: \(Self.serviceTypes)")
        
        discover(duration, token)
        
        // Start local TCP subnet scanning.
        sweep { [weak self] result in self?.applySweep(result, token: token) }

        if duration > Self.arpReadDelay {
            DispatchQueue.main.asyncAfter(deadline: .now() + Self.arpReadDelay) { [weak self] in self?.applyARP(token: token) }
        }

        // End the scan after the specified duration.
        let endWorkItem = DispatchWorkItem { [weak self] in
            guard let self = self else { return }
            self.applyARP(token: token)
            for browser in self.bonjourBrowsers { browser.cancel() }
            self.bonjourBrowsers.removeAll()
            self.lastScanCompleted = true
            self.isScanning = false
            self.scanEndWorkItem = nil
            self.logger.info("Scan ended after \(duration) seconds.")
        }
        scanEndWorkItem = endWorkItem
        DispatchQueue.main.asyncAfter(deadline: .now() + duration, execute: endWorkItem)
    }

    /// Stops an in-flight scan immediately so a fresh one can start, and does nothing when no scan is running.
    func cancelScan() {
        guard isScanning else { return }
        scanToken += 1
        scanEndWorkItem?.cancel()
        scanEndWorkItem = nil
        for browser in bonjourBrowsers { browser.cancel() }
        bonjourBrowsers.removeAll()
        ssdpSource?.cancel()
        ssdpSource = nil
        stopActiveResolves()
        isScanning = false
        logger.info("Scan cancelled for restart.")
    }

    private func startDiscovery(duration: TimeInterval, token: Int) {
        // Start Bonjour scanning.
        for type in Self.serviceTypes {
            createAndStartBrowser(for: type, token: token)
        }
        
        // Start SSDP scanning with the provided duration.
        scanSSDP(duration: duration, token: token)
    }

    /// Lists the swept addresses of the current scan, attaching an answer to a row already listed at that address. Main queue only.
    private func applySweep(_ result: SweepResult, token: Int) {
        guard token == scanToken else { return }
        var annotatedListedRow = false
        for ip in result.addresses {
            if let listed = devices.first(where: { $0.resolvedIPAddress == ip }) {
                guard let answer = result.answers[ip] else { continue }
                listed.sweepAnswer = answer
                annotatedListedRow = true
            } else {
                let device = Device(serviceName: ip, serviceDomain: "local", serviceType: "tcp")
                device.resolvedIPAddress = ip
                device.resolveSettled = true
                device.isAssumed = ip == result.assumedGateway
                device.sweepAnswer = result.answers[ip]
                devices.append(device)
                logger.info("Local scan discovered device at IP: \(ip)")
            }
        }
        if annotatedListedRow { republishDevices() }
    }

    /// Lists the devices that only answered ARP. Main queue only.
    func applyARP(token: Int) {
        guard token == scanToken, isScanning else { return }
        func addresses(_ device: Device) -> Set<String> { device.resolvedAddresses.union(device.arpAddresses).union([device.resolvedIPAddress].compactMap { $0 }) }
        let listed = devices.reduce(into: Set<String>()) { $0.formUnion(addresses($1)) }
        guard let plan = arpPlan?(listed, Set(devices.filter(\.isAssumed).compactMap(\.resolvedIPAddress))) else { return }
        let changed = arpAnswersForAll != plan.answersForAll || !plan.confirmed.isEmpty || !plan.extraAddresses.isEmpty
        arpAnswersForAll = plan.answersForAll
        for device in devices where device.isAssumed && device.resolvedIPAddress.map(plan.confirmed.contains) == true {
            device.isAssumed = false
            device.answeredARP = true
        }
        let found = plan.rows.map { ip in
            let device = Device(serviceName: ip, serviceDomain: "local", serviceType: "tcp")
            device.resolvedIPAddress = ip
            device.resolveSettled = true
            device.answeredARP = true
            return device
        }
        for (owner, extra) in plan.extraAddresses {
            (devices + found).first { addresses($0).contains(owner) }?.arpAddresses.formUnion(extra)
        }
        logger.info("ARP read: \(plan.rows.count) new rows, \(plan.extraAddresses.count) devices with further addresses, answers for all: \(plan.answersForAll)")
        if !found.isEmpty { devices.append(contentsOf: found) } else if changed { republishDevices() }
    }

    /// Stops every in-flight resolve and drops its references first, so the callbacks a stop() triggers find no mapping and return.
    private func stopActiveResolves() {
        let inFlight = Array(activeNetServices.values)
        activeNetServices.removeAll()
        serviceToDeviceId.removeAll()
        fallbackStarted.removeAll()
        wifiLookupStarted.removeAll()
        for service in inFlight { service.stop() }
    }
    
    // MARK: - Bonjour Scanning
    private func createAndStartBrowser(for serviceType: String, token: Int) {
        let descriptor = NWBrowser.Descriptor.bonjourWithTXTRecord(type: serviceType, domain: nil)
        let parameters: NWParameters = serviceType.contains("_udp") ? .udp : .tcp
        let browser = NWBrowser(for: descriptor, using: parameters)
        let capturedServiceType: String = serviceType
        
        browser.stateUpdateHandler = { [weak self] (state: NWBrowser.State) -> Void in
            guard let self = self else { return }
            self.logger.info("Bonjour browser for \(capturedServiceType) state: \(String(describing: state))")
            if case .failed(let error) = state {
                self.logger.error("Bonjour browser for \(capturedServiceType) failed: \(error.localizedDescription)")
            }
        }
        
        browser.browseResultsChangedHandler = { [weak self] (results: Set<NWBrowser.Result>, changes: Set<NWBrowser.Result.Change>) -> Void in
            guard let self = self else { return }
            self.processBrowseResults(results, changes: changes, token: token)
        }
        
        browser.start(queue: bonjourQueue)
        bonjourBrowsers.append(browser)
    }
    
    /// The changes alone give the whole list: the first call has every result as added, and a service that is also heard on another
    /// interface, or sends another record, is changed.
    private func processBrowseResults(_ results: Set<NWBrowser.Result>, changes: Set<NWBrowser.Result.Change>, token: Int) {
        var found: [NWBrowser.Result] = [], gone: [NWBrowser.Result] = []
        for change in changes {
            switch change {
            case .added(let result), .changed(_, let result, _): found.append(result)
            case .removed(let result): if !results.contains(where: { $0.endpoint == result.endpoint }) { gone.append(result) }
            case .identical: break
            @unknown default: break
            }
        }
        guard !found.isEmpty || !gone.isEmpty else { return }
        DispatchQueue.main.async { [found, gone] in
            for result in found {
                // Never surface this app's own Bonjour preflight probe (LocalNetworkPermissionGate.swift) as a discovered device.
                // The prefix check tolerates the type with or without a trailing dot (devices have reported it undotted).
                guard case .service(let name, let type, let domain, _) = result.endpoint,
                      !type.hasPrefix("_mdnssharklnp._tcp"), !name.hasPrefix("_mdnssharklnp._tcp") else { continue }
                // The record's own bytes: its dictionary keeps only the last of equal keys.
                var txt: Data?
                if case .bonjour(let record) = result.metadata { txt = record.data }
                self.appendBrowsedService(name: name, type: type, domain: domain, token: token, txt: txt, interfaces: result.interfaces.map(\.name))
            }
            for result in gone {
                guard case .service(let name, let type, let domain, _) = result.endpoint else { continue }
                self.noteRemoved(name: name, type: type, domain: domain, token: token)
            }
        }
    }

    private func row(name: String, type: String, domain: String) -> Device? {
        devices.first { $0.serviceName == name && $0.serviceDomain == domain && $0.serviceType == type }
    }

    /// Dates a service that went away; the row stays. Main queue only.
    func noteRemoved(name: String, type: String, domain: String, token: Int, at date: Date = Date()) {
        guard token == scanToken, isScanning, let device = row(name: name, type: type, domain: domain) else { return }
        device.removedAt = date
        republishDevices()
    }

    /// Adds a browsed service once and starts its resolve; a later result only updates what it said. Main queue only.
    func appendBrowsedService(name: String, type: String, domain: String, token: Int, txt: Data? = nil, interfaces: [String] = []) {
        guard token == scanToken else { return }
        if let listed = row(name: name, type: type, domain: domain) {
            if listed.noteBrowse(txt: txt, interfaces: interfaces) { republishDevices() }
            return
        }
        let device = Device(serviceName: name, serviceDomain: domain, serviceType: type)
        device.noteBrowse(txt: txt, interfaces: interfaces)
        devices.append(device)
        logger.info("Bonjour discovered: \(name) in domain: \(domain) of type: \(type)")
        resolveService(name: name, type: type, domain: domain)
    }
    
    private func resolveService(name: String, type: String, domain: String) {
        let netService = NetService(domain: domain, type: type, name: name)
        netService.delegate = self
        netService.schedule(in: RunLoop.main, forMode: .common)
        // Must outlive this function's scope until a delegate callback
        // fires; see the activeNetServices doc comment above.
        activeNetServices[ObjectIdentifier(netService)] = netService
        if let device = row(name: name, type: type, domain: domain) {
            serviceToDeviceId[ObjectIdentifier(netService)] = device.id
            // Backstop for a resolve whose fallback never calls back, so the row cannot stay hidden as pending forever.
            DispatchQueue.main.asyncAfter(deadline: .now() + Self.resolveSettleTimeout) { [weak self] in
                guard let self, !device.resolveSettled else { return }
                self.settleResolve(device, reason: "timed out")
            }
        }
        logger.info("Resolving service: \(name) \(type) \(domain)")
        netService.resolve(withTimeout: 10.0)
    }

    /// Longer than the NetService resolve timeout so it only fires when neither delegate path nor the fallback resolver settled the row.
    static let resolveSettleTimeout: TimeInterval = 15.0

    /// Marks a row's resolve as answered and republishes so the view model stops holding it back. Main queue only.
    private func settleResolve(_ device: Device, reason: String) {
        device.resolveSettled = true
        logger.debug("Resolve settled (\(reason)): name=\(device.serviceName) type=\(device.serviceType) hostName=\(device.hostName ?? "nil") ip=\(device.resolvedIPAddress ?? "nil")")
        republishDevices()
    }
    
    // MARK: - SSDP/UPnP Scanning via UDP
    private func scanSSDP(duration: TimeInterval, token: Int) {
        let ssdpAddress = "239.255.255.250"
        let ssdpPort: UInt16 = 1900
        let ssdpMessage = """
        M-SEARCH * HTTP/1.1\r
        HOST: 239.255.255.250:1900\r
        MAN: "ssdp:discover"\r
        MX: 3\r
        ST: ssdp:all\r
        \r\n
        """
        
        let sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        if sock < 0 {
            logger.error("SSDP socket creation failed")
            return
        }
        
        var ttl: Int32 = 2
        setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, socklen_t(MemoryLayout<Int32>.size))
        
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = ssdpPort.bigEndian
        inet_pton(AF_INET, ssdpAddress, &addr.sin_addr)
        
        let sendResult = ssdpMessage.withCString { ptr -> ssize_t in
            return withUnsafePointer(to: &addr) { addrPtr in
                addrPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPtr in
                    sendto(sock, ptr, strlen(ptr), 0, sockaddrPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        
        if sendResult < 0 {
            logger.error("SSDP sendto failed")
            close(sock)
            return
        }
        logger.info("SSDP M-SEARCH message sent.")
        
        let source = DispatchSource.makeReadSource(fileDescriptor: sock, queue: DispatchQueue.global())
        source.setEventHandler { [weak self] in
            // The source fires again while datagrams wait, so a flood cannot hold the queue past the end of the scan.
            for _ in 0..<64 {
                guard let reply = UDPReplies.receive(sock) else { return }
                self?.receiveSSDP(reply, token: token)
            }
        }
        source.setCancelHandler {
            close(sock)
        }
        source.resume()
        ssdpSource = source

        DispatchQueue.global().asyncAfter(deadline: .now() + duration) {
            source.cancel()
        }
    }
    
    static let maxSSDPReplies = 32
    /// More than twice what is shown, so a hostile reply cannot slow every merge.
    private static let maxSSDPLines = 128

    /// Lists one datagram at the address that sent it. A `LOCATION` elsewhere gets a row of its own, never joined to the sender's.
    func receiveSSDP(_ reply: UDPReplies.Reply, token: Int) {
        var head = HTTPBannerParser.Head(reply.data)
        let dropped = head.cut(to: Self.maxSSDPLines)
        DispatchQueue.main.async { [weak self] in
            guard let self, token == self.scanToken else { return }
            if head.statusLine != nil { self.addSSDP(head, dropped: dropped, sender: reply.sender) } else { self.addUnreadSSDP(reply) }
        }
    }

    private func addSSDP(_ head: HTTPBannerParser.Head, dropped: Int, sender: String) {
        let usn = head.first("usn"), location = head.first("location")
        if let known = devices.first(where: { $0.ssdpSender == sender && $0.ssdpHead != nil && $0.usn == usn && $0.ssdpHead?.first("location") == location }) {
            guard var joined = known.ssdpHead else { return }
            known.ssdpNotKept += joined.add(head, limit: Self.maxSSDPLines)
            known.ssdpHead = joined
            return republishDevices()
        }
        guard let row = newSSDPRow(usn ?? location ?? "SSDP reply", sender: sender) else { return }
        row.ssdpServer = head.first("server")
        row.usn = usn
        row.ssdpHead = head
        row.ssdpNotKept = dropped
        let url = location.flatMap(URL.init(string:))?.withCanonicalHost
        row.locationURL = url
        devices.append(row)
        logger.info("SSDP reply from \(sender)")
        guard let url, let host = url.host, host != sender else { row.port = url?.servicePort; return }
        guard !devices.contains(where: { $0.ssdpSender == sender && !$0.isHeardSSDP && $0.locationURL == url }) else { return }
        let named = Device(serviceName: usn ?? url.absoluteString, serviceDomain: "ssdp", serviceType: "ssdp")
        // A DNS-named LOCATION has no address; its name lets the row attach by host or show as a service.
        if Self.isIPAddressLiteral(host) { named.resolvedIPAddress = host } else { (named.hostName, named.friendlyName) = (host, row.ssdpServer) }
        (named.ssdpSender, named.locationURL, named.port, named.resolveSettled) = (sender, url, url.servicePort, true)
        devices.append(named)
    }

    private func addUnreadSSDP(_ reply: UDPReplies.Reply) {
        let facts = [DeviceFact(label: "Reply not decoded", value: UDPReplies.text(reply, port: 1900), source: .ssdpReply)].compactMap { $0 }
        guard !devices.contains(where: { $0.ssdpSender == reply.sender && $0.ssdpFacts == facts }), let row = newSSDPRow("SSDP reply", sender: reply.sender) else { return }
        row.ssdpFacts = facts
        devices.append(row)
    }

    /// Nil when the sender has as many rows as it may; the reply is counted instead.
    private func newSSDPRow(_ name: String, sender: String) -> Device? {
        let earlier = devices.filter { $0.ssdpSender == sender && $0.isHeardSSDP }
        guard earlier.count < Self.maxSSDPReplies else {
            earlier[0].ssdpMore += 1
            republishDevices()
            return nil
        }
        let row = Device(serviceName: name, serviceDomain: "ssdp", serviceType: "ssdp")
        (row.ssdpSender, row.resolvedIPAddress, row.resolveSettled) = (sender, sender, true)
        return row
    }

    // MARK: - NetServiceDelegate
    /// Sent once per address found while the resolve runs to its timeout (see NetService.resolve(withTimeout:)), so the service
    /// stays alive here and the row is recomputed from every address known so far; release happens in didStop or didNotResolve.
    func netServiceDidResolveAddress(_ sender: NetService) {
        let key = ObjectIdentifier(sender)
        guard activeNetServices[key] != nil, let deviceID = serviceToDeviceId[key],
              let device = devices.first(where: { $0.id == deviceID }) else {
            // Expected after cancelScan or a restart released the resolve; the late callback has nothing to update.
            logger.debug("No device mapping for resolved service \(sender.name)")
            return
        }
        let parsed = (sender.addresses ?? []).compactMap { Self.ipAddress(fromSockaddr: $0) }
        logger.debug("Resolved service: name=\(sender.name) type=\(sender.type) hostName=\(sender.hostName ?? "nil") addresses=\(parsed)")
        let txt = Self.txtRecords(from: sender.txtRecordData())
        let hostName = sender.hostName
        let port = sender.port
        // Kept also when no address came with them.
        DispatchQueue.main.async {
            if let hostName { device.hostName = hostName }
            if port > 0 { device.port = port }
            if let txt, !txt.isEmpty { device.resolvedTXT = txt }
        }
        // A host that also has a self-assigned 169.254 address answers with both IPv4s in no fixed order, so pick by preference rather than arrival.
        guard let foundIP = Self.preferredAddress(from: parsed) else {
            logger.warning("No valid IP parsed yet for \(sender.name)")
            startFallbackResolveIfNeeded(for: sender, device: device)
            return
        }
        DispatchQueue.main.async {
            self.recordAddresses(parsed, for: device)
            self.logger.info("Resolved \(sender.name) to IP: \(foundIP) on port: \(port) from \(parsed.count) address(es)")
            // Settled on the first address so the row shows promptly; later callbacks only refine and republish it.
            self.settleResolve(device, reason: "address")
        }
    }

    /// Adds resolved addresses to a row and keys it by the best one known. A host that answered only over a direct link, such as a USB
    /// cable, is asked for once more over Wi-Fi, so it is not listed apart from its Wi-Fi address. Main queue only.
    func recordAddresses(_ addresses: [String], for device: Device) {
        device.resolvedAddresses.formUnion(addresses)
        device.resolvedIPAddress = Self.preferredAddress(from: Array(device.resolvedAddresses))
        guard device.resolvedIPAddress?.hasPrefix("169.254.") == true, let host = device.hostName, let key = device.hostKey,
              wifiLookupStarted.insert(key).inserted else { return }
        let token = scanToken
        wifiLookup(host) { [weak self] address in
            guard let self, token == self.scanToken, let address else { return }
            self.logger.info("Wi-Fi lookup of \(host) found \(address)")
            self.recordAddresses([address], for: device)
            self.republishDevices()
        }
    }

    /// Sent when the resolve reached its timeout or was stopped; the one place a service that found addresses is released.
    func netServiceDidStop(_ sender: NetService) {
        guard let device = releaseResolve(for: sender) else { return }
        logger.debug("Resolve stopped: name=\(sender.name) ip=\(device.resolvedIPAddress ?? "nil")")
        DispatchQueue.main.async {
            guard !device.resolveSettled else { return }
            self.settleResolve(device, reason: "stopped without an address")
        }
    }

    func netService(_ sender: NetService, didNotResolve errorDict: [String : NSNumber]) {
        logger.error("Failed to resolve \(sender.name) with error: \(errorDict)")
        // A failed row still counts as answered: it is shown as a service instead of being held back as pending.
        guard let device = releaseResolve(for: sender) else { return }
        DispatchQueue.main.async {
            guard !device.resolveSettled else { return }
            self.settleResolve(device, reason: "did not resolve")
        }
    }

    /// Drops the strong reference and mapping for a finished resolve; nil when already released, so a repeated callback is a no-op.
    private func releaseResolve(for sender: NetService) -> Device? {
        let key = ObjectIdentifier(sender)
        guard activeNetServices.removeValue(forKey: key) != nil else { return nil }
        fallbackStarted.remove(key)
        guard let deviceID = serviceToDeviceId.removeValue(forKey: key) else { return nil }
        return devices.first(where: { $0.id == deviceID })
    }

    /// The DNS-SD fallback, started once per service when a resolve callback carried no usable address.
    private func startFallbackResolveIfNeeded(for sender: NetService, device: Device) {
        let key = ObjectIdentifier(sender)
        guard !fallbackStarted.contains(key) else { return }
        fallbackStarted.insert(key)
        logger.info("Attempting fallback resolution for \(sender.name)")
        DNSServiceResolver.resolve(name: sender.name, type: sender.type, domain: sender.domain) { answer in
            DispatchQueue.main.async {
                if let answer {
                    if device.resolvedTXT == nil, let txt = Self.txtRecords(from: answer.txt), !txt.isEmpty { device.resolvedTXT = txt }
                    if let interface = answer.interface, !device.interfaces.contains(interface) { device.interfaces.append(interface) }
                }
                // A real address that arrived meanwhile wins; the fallback only ever names the host.
                guard device.resolvedIPAddress == nil else { return self.republishDevices() }
                if let answer {
                    device.hostName = answer.host
                    device.port = Int(answer.port)
                    self.logger.info("Fallback resolved \(sender.name) to host: \(answer.host) on port: \(answer.port)")
                    self.settleResolve(device, reason: "fallback host")
                } else {
                    self.logger.error("Fallback resolution failed for \(sender.name)")
                    self.settleResolve(device, reason: "fallback failed")
                }
            }
        }
    }

    /// The entries of a TXT record (RFC 6763, 6.4), the first of equal keys under its name and a later one as "key (2)".
    /// A key without "=" gets an empty value, and one whose value is not text is "key (hex)". Read here because NetService crashes on a missing value and NWTXTRecord keeps the last key.
    static func txtRecords(from data: Data?) -> [String: String]? {
        guard let data else { return nil }
        var records: [String: String] = [:], seen = Set<String>()
        var rest = data[...]
        while let length = rest.popFirst() {
            // A length past the end takes what is there.
            let entry = rest.prefix(Int(length))
            rest = rest.dropFirst(Int(length))
            guard !entry.isEmpty else { continue }
            let name = entry.prefix { $0 != UInt8(ascii: "=") }, value = entry.dropFirst(name.count + 1)
            let received = String(data: name, encoding: .utf8) ?? HTTPBannerParser.hex(name)
            var key = received, count = 1
            while !seen.insert(key.lowercased()).inserted { count += 1; key = "\(received) (\(count))" }
            if let text = String(data: value, encoding: .utf8) { records[key] = text } else { records[key + " (hex)"] = HTTPBannerParser.hex(value) }
        }
        return records
    }

    /// True for an IPv4 or IPv6 literal (an optional "%zone" suffix is ignored), false for a DNS name.
    static func isIPAddressLiteral(_ text: String) -> Bool {
        let bare = text.split(separator: "%", maxSplits: 1).first.map(String.init) ?? text
        var v4 = in_addr(), v6 = in6_addr()
        return inet_pton(AF_INET, bare, &v4) == 1 || inet_pton(AF_INET6, bare, &v6) == 1
    }

    /// Picks the address a host is keyed by: a LAN IPv4 first, then a link-local IPv4, then a routable IPv6, then fe80, then a bare
    /// host name from the fallback resolver. Ties break on the smallest address so the key never depends on which service resolved first.
    static func preferredAddress(from addresses: [String]) -> String? {
        addresses.min(by: isAddressOrdered)
    }

    /// The ordering behind `preferredAddress`, also used to list a device's addresses: IPv4 before IPv6, and within a rank by value.
    static func isAddressOrdered(_ a: String, before b: String) -> Bool {
        func rank(_ ip: String) -> Int {
            if ip.contains(":") { return ip.lowercased().hasPrefix("fe80") ? 3 : 2 }
            guard ip.allSatisfy({ $0.isNumber || $0 == "." }) else { return 4 }
            return ip.hasPrefix("169.254.") ? 1 : 0
        }
        func octets(_ ip: String) -> [Int] { ip.split(separator: ".").map { Int($0) ?? 0 } }
        let (ra, rb) = (rank(a), rank(b))
        if ra != rb { return ra < rb }
        if ra <= 1 { return octets(a).lexicographicallyPrecedes(octets(b)) }
        return a < b
    }

    // Device is a class, so in-place field updates never fire $devices; reassign so the view model re-merges.
    private func republishDevices() {
        let current = devices
        devices = current
    }

    /// The numeric host of a sockaddr as getnameinfo prints it: a plain IPv4, or an IPv6 that keeps its "%scope" when link-local.
    static func ipAddress(fromSockaddr data: Data) -> String? {
        guard data.count >= MemoryLayout<sockaddr>.size, data.count <= MemoryLayout<sockaddr_storage>.size else { return nil }
        var storage = sockaddr_storage()
        withUnsafeMutableBytes(of: &storage) { _ = data.copyBytes(to: $0) }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let result = withUnsafePointer(to: &storage) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getnameinfo($0, socklen_t(data.count), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST)
            }
        }
        guard result == 0 else { return nil }
        return String(cString: host)
    }
}

