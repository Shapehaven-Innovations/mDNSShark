// PacketTunnelProvider.swift (compiled into PacketTunnel target)
import NetworkExtension
import Network
import Foundation
import HTTPExchange
import Darwin
import os

class PacketTunnelProvider: NEPacketTunnelProvider {
    private var sequence = CaptureSequence()   // mutated only on logQueue
    private var forwarder: PacketForwarder?
    private var mdnsListener: BSDMDNSListener?
    private lazy var pcapWriter = PCAPWriter(fileURL: pcapFileURL)
    // Each item frees its temporary objects, because recording makes large ones and this process has little memory.
    private let logQueue = DispatchQueue(label: "com.mDNSShark.provider.log", autoreleaseFrequency: .workItem)
    private lazy var packetLog = PacketLogWriter(queue: logQueue)   // logQueue only
    /// The protocols to record. Reading the setting for every packet is slow, so it is read once a second (logQueue only).
    private var recordedProtocols: (names: Set<String>, readAt: TimeInterval)?
    /// Nil when recording is off, when its file could not be opened and after stopTunnel (logQueue only).
    private var exchangeRecorder: ExchangeRecorder?
    /// Decrypted bytes waiting for logQueue, so a fast transfer cannot fill the memory.
    private let enqueueBudget = OSAllocatedUnfairLock(initialState: EnqueueBudget(limit: 0))
    /// Packets waiting for logQueue. iOS ends this process at about 50 MB, so a packet that does not fit is relayed but not logged.
    private let packetBudget = OSAllocatedUnfairLock(initialState: EnqueueBudget(limit: 8 << 20))
    /// Bytes waiting for logQueue above which the tunnel reads no more packets until those are logged.
    private static let logBacklogLimit = 2 << 20
    private let unloggedPackets = OSAllocatedUnfairLock(initialState: 0)
    /// Nil before the capture starts and after stopTunnel (logQueue only).
    private var siteTracker: SiteTracker?
    private var sitesTimer: DispatchSourceTimer?   // lifecycleQueue only
    /// Nil before the capture starts and after stopTunnel (logQueue only).
    private var connectionLog: ConnectionLog?
    /// "small" or "standard" while recording, for capture-meta.json (lifecycleQueue only).
    private var exchangeLimitsName: String?
    #if DEBUG
    private var memoryLogTimer: DispatchSourceTimer?   // lifecycleQueue only
    #endif
    // Start and stop bodies both run on this serial queue, so stopTunnel arriving before the settings completion cannot interleave with startup.
    private let lifecycleQueue = DispatchQueue(label: "com.mDNSShark.provider.lifecycle")
    private var stopped = false            // lifecycleQueue only
    /// What startMDNSListener wrote this session; nil when stopTunnel ran before startup reached it (lifecycleQueue only).
    private var mdnsListenerStatusThisSession: String?
    /// Bytes this process could still use at start; written to capture-meta.json (lifecycleQueue only).
    private var availableMemoryAtStart = 0
    private let runningLock = OSAllocatedUnfairLock(initialState: false)   // read on the NE queue in readLoop
    private let logger = Logger(subsystem: "com.mDNSShark.PacketTunnel", category: "routing")

    /// Recorded at startTunnel so capture-meta.json can tell "the LAN route was never added" apart from "added but the on-link route still won".
    private var lanInterfaceIPv4 = ""
    private var lanRouteStatus = "not attempted (includeAllNetworksInCapture off)"
    /// Both settings are read once at start, because a change applies to the next capture (lifecycleQueue only).
    private var capturesLAN = false
    private var dnsServers: [String] = []
    /// The subnet and routers in use, kept with LAN capture off too (lifecycleQueue only).
    private var lanRoutes = LANCaptureRoutes(lan: nil, routers: [])
    /// Follows network changes until stopTunnel (lifecycleQueue only).
    private var networkMonitor: NWPathMonitor?
    private var pendingLANUpdate: DispatchWorkItem?
    private var isApplyingRoutes = false
    private var routeFailures = 0

    private let sharedFileURL: URL = {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.beta.mDNSShark")!
            .appendingPathComponent("packets.log")
    }()

    private let pcapFileURL: URL = {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.beta.mDNSShark")!
            .appendingPathComponent("capture.pcap")
    }()

    private let metaFileURL: URL = {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.beta.mDNSShark")!
            .appendingPathComponent("capture-meta.json")
    }()

    private let exchangesLogURL: URL = {
        CaptureFileProtection.exchangesLogURL(in: FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.beta.mDNSShark")!)
    }()

    private let sitesFileURL: URL = {
        SiteSnapshot.fileURL(in: FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.beta.mDNSShark")!)
    }()

    private let connectionsLogURL: URL = {
        ConnectionEvent.fileURL(in: FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.beta.mDNSShark")!)
    }()

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        lifecycleQueue.async {
            self.capturesLAN = SharedSettings.includeAllNetworksInCapture
            self.dnsServers = SharedSettings.dnsServers
            guard self.capturesLAN else { self.applySettings(gateways: [], completionHandler: completionHandler); return }
            self.lanRouteStatus = "not added (stopped while reading the router address)"
            self.readGateways { self.applySettings(gateways: $0, completionHandler: completionHandler) }
        }
    }

    /// The IPv4 default gateways iOS reports once one lies in the LAN subnet, empty after one second without any (lifecycleQueue only).
    private func readGateways(_ done: @escaping ([String]) -> Void) {
        guard let lan = LANRouteSelection.route(from: BSDMDNSListener.interfaceDescriptors()) else { done([]); return }
        let monitor = NWPathMonitor()
        var isDone = false
        let finish: ([String]) -> Void = { gateways in
            guard !isDone else { return }
            isDone = true
            monitor.pathUpdateHandler = nil
            monitor.cancel()
            done(gateways)
        }
        monitor.pathUpdateHandler = { path in
            let gateways = Self.ipv4Gateways(of: path)
            // A path without the router, as during a Wi-Fi change, may be followed by a better one.
            if !LANRouteSelection.routers(among: gateways, in: lan).isEmpty { finish(gateways) }
        }
        monitor.start(queue: lifecycleQueue)
        lifecycleQueue.asyncAfter(deadline: .now() + 1) { finish([]) }
    }

    private static func ipv4Gateways(of path: Network.NWPath) -> [String] {
        path.gateways.compactMap { endpoint in
            guard case .hostPort(.ipv4(let address), _) = endpoint else { return nil }
            return LANIPv4Route.dotted([UInt8](address.rawValue))
        }
    }

    /// Runs on lifecycleQueue.
    private func applySettings(gateways: [String], completionHandler: @escaping (Error?) -> Void) {
        guard !stopped else { completionHandler(Self.cancelledError); return }
        // The subnet comes from the listener's interface ranking (LANRouteSelection), never from a BSD name such as en0.
        let lan = LANRouteSelection.route(from: BSDMDNSListener.interfaceDescriptors())
        lanRoutes = LANCaptureRoutes(lan: lan, routers: lan.map { LANRouteSelection.routers(among: gateways, in: $0) } ?? [])
        if capturesLAN {
            lanInterfaceIPv4 = lan?.addressText ?? ""
            lanRouteStatus = lanRoutes.statusText
            logger.debug("startTunnel: includeAllNetworksInCapture=true, lanIPv4=\(self.lanInterfaceIPv4, privacy: .private), lanRoute=\(self.lanRouteStatus, privacy: .private(mask: .hash))")
        }
        setTunnelNetworkSettings(tunnelSettings(for: lanRoutes)) { [weak self] error in
            if let error { completionHandler(error); return }
            guard let self else { completionHandler(Self.cancelledError); return }
            self.lifecycleQueue.async {
                guard !self.stopped else { completionHandler(Self.cancelledError); return }
                self.runStart(completionHandler: completionHandler)
            }
        }
    }

    /// Runs on lifecycleQueue.
    private func tunnelSettings(for routes: LANCaptureRoutes) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        // 100.64.0.0/10 (RFC 6598 CGNAT range) rarely collides with a real LAN (some guest Wi-Fi uses it), unlike the old 192.168.100.1/24 that matched a tester's Wi-Fi.
        let ipv4 = NEIPv4Settings(addresses: ["100.64.0.1"], subnetMasks: ["255.255.255.0"])
        var includedRoutes = [NEIPv4Route.default()]
        // Opt-in LAN capture adds the LAN subnet route and one for the router's own address, because the subnet route alone never catches router traffic.
        if capturesLAN, let lan = routes.lan {
            includedRoutes.append(NEIPv4Route(destinationAddress: lan.networkText, subnetMask: lan.netmaskText))
            includedRoutes += routes.routers.map { NEIPv4Route(destinationAddress: $0, subnetMask: "255.255.255.255") }
        }
        ipv4.includedRoutes = includedRoutes
        settings.ipv4Settings = ipv4
        settings.dnsSettings = NEDNSSettings(servers: dnsServers)
        settings.mtu = 1500
        return settings
    }

    // MARK: - Network changes during a capture

    /// Runs on lifecycleQueue.
    private func followNetworkChanges() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in self?.scheduleLANUpdate() }
        monitor.start(queue: lifecycleQueue)
        networkMonitor = monitor
    }

    /// A Wi-Fi change reports several paths, so only the last one of a burst counts (lifecycleQueue only).
    private func scheduleLANUpdate(after delay: TimeInterval = 1) {
        pendingLANUpdate?.cancel()
        let item = DispatchWorkItem { [weak self] in self?.updateLANRoutes() }
        pendingLANUpdate = item
        lifecycleQueue.asyncAfter(deadline: .now() + delay, execute: item)
    }

    /// One request at a time; its completion checks again, so a change in between is not missed (lifecycleQueue only).
    private func updateLANRoutes() {
        guard !stopped, !isApplyingRoutes, let monitor = networkMonitor,
              let new = lanRoutes.replacement(lan: LANRouteSelection.route(from: BSDMDNSListener.interfaceDescriptors()),
                                              gateways: Self.ipv4Gateways(of: monitor.currentPath)) else { return }
        guard capturesLAN else {
            lanRoutes = new
            forwarder?.updateLAN(route: nil, subnet: new.lan)
            return
        }
        isApplyingRoutes = true
        setTunnelNetworkSettings(tunnelSettings(for: new)) { [weak self] error in
            guard let self else { return }
            self.lifecycleQueue.async { self.finishLANUpdate(new, error: error) }
        }
    }

    /// Runs on lifecycleQueue.
    private func finishLANUpdate(_ new: LANCaptureRoutes, error: Error?) {
        isApplyingRoutes = false
        guard !stopped else { return }
        let time = Date().formatted(.iso8601)
        if let error {
            routeFailures += 1
            if routeFailures == 1 { lanRouteStatus += "; \(time) network change, routes not replaced: \(error.localizedDescription)" }
            scheduleLANUpdate(after: min(60, pow(2, Double(routeFailures))))
        } else {
            routeFailures = 0
            lanRoutes = new
            forwarder?.updateLAN(route: new.lan, subnet: new.lan)
            let address = new.lan?.addressText ?? ""
            if lanInterfaceIPv4.isEmpty { lanInterfaceIPv4 = address }
            lanRouteStatus += "; \(time) network change, \(new.statusText), this device \(address)"
            scheduleLANUpdate()
        }
        logger.debug("network change: lanRoute=\(self.lanRouteStatus, privacy: .private(mask: .hash))")
    }

    private static let cancelledError = NSError(domain: "com.mDNSShark.PacketTunnel", code: Int(ECANCELED))

    /// Runs on lifecycleQueue once the network settings are applied and stopTunnel has not run.
    private func runStart(completionHandler: @escaping (Error?) -> Void) {
        availableMemoryAtStart = os_proc_available_memory()
        logger.info("available memory at start: \(self.availableMemoryAtStart) bytes")
        runningLock.withLock { $0 = true }

        // Clear the previous session log
        logQueue.sync { packetLog.open(sharedFileURL) }

        var pcapReady = true
        do {
            try pcapWriter.startCapture()
        } catch {
            // PCAP unavailable (disk full, permissions) - tunnel still runs, export will fail
            pcapReady = false
        }
        // Written even when the pcap failed, so the previous session's metadata never survives a new start.
        let start = Date()
        writeMeta(CaptureFileProtection.provisionalMeta(start: start, availableMemory: availableMemoryAtStart))
        startSiteTracker(captureStart: start)
        let isRecordingExchanges = openExchangeRecorder()

        let fwd = PacketForwarder(
            flow: packetFlow,
            lanRoute: capturesLAN ? lanRoutes.lan : nil,
            lanSubnet: lanRoutes.lan,
            tlsEvents: tlsEvents(recordingExchanges: isRecordingExchanges),
            onConnection: { [weak self] event in
                self?.logQueue.async { self?.log(event) }
            },
            onPacket: { [weak self] rawIP, direction, isReconstructed in
                self?.handle(rawIP: rawIP, direction: direction, isReconstructed: isReconstructed)
            }
        )
        fwd.start()
        forwarder = fwd
        readLoop()
        #if DEBUG
        startMemoryLog()
        #endif
        startMDNSListener(pcapReady: pcapReady)
        followNetworkChanges()
        completionHandler(nil)
    }

    private func readLoop() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, self.runningLock.withLock({ $0 }) else { return }
            self.forwarder?.handleOutbound(packets, protocols: protocols)
            // An app can send far faster than the log takes it. Reading waits for the log then, which slows TCP down instead of leaving packets out of the log.
            if self.packetBudget.withLock({ $0.queued }) > Self.logBacklogLimit {
                self.logQueue.async { [weak self] in self?.readLoop() }
            } else {
                self.readLoop()
            }
        }
    }

    // Dispatched to logQueue so sequence, packetLog, and pcapWriter are accessed serially.
    private func handle(rawIP: Data, direction: PacketDirection, isReconstructed: Bool,
                        timestamp: Date = Date(), captureSource: PacketModel.CaptureSource = .tunnel) {
        // The bytes plus the queued block.
        let cost = rawIP.count + 512
        guard packetBudget.withLock({ $0.admit(cost: cost) }) else {
            unloggedPackets.withLock { $0 += 1 }
            return
        }
        logQueue.async { [weak self] in
            guard let self else { return }
            defer { self.packetBudget.withLock { $0.release(cost: cost) } }
            // Before the protocol filter: the list shows what the phone contacted, not what was logged.
            if captureSource == .tunnel { self.siteTracker?.observe(rawIP: rawIP, direction: direction, at: timestamp) }
            let packet = PacketParser.parse(rawIP, frameNumber: self.sequence.nextFrameNumber, timestamp: timestamp,
                                            direction: direction, isReconstructed: isReconstructed, captureSource: captureSource)
            guard self.isRecorded(packet.protocolName) else { return }
            // Only packets written to the pcap consume a frame number, so app frame N is Wireshark frame N.
            self.sequence.recordFrame()
            self.packetLog.append(packet)
            // Every inbound packet has headers the relay wrote, UDP replies too.
            self.pcapWriter.appendPacket(rawIP, at: packet.timestamp, isReconstructed: isReconstructed || direction == .inbound)
        }
    }

    // Called on logQueue.
    private func isRecorded(_ protocolName: String) -> Bool {
        let now = ProcessInfo.processInfo.systemUptime
        if let recorded = recordedProtocols, now - recorded.readAt < 1 { return SharedSettings.records(protocolName, filter: recorded.names) }
        let names = SharedSettings.captureFilterProtocols
        recordedProtocols = (names, now)
        return SharedSettings.records(protocolName, filter: names)
    }

    // MARK: - Sites contacted

    /// Always empties sites.json, so the list never belongs to an older capture.
    private func startSiteTracker(captureStart: Date) {
        if !CaptureFileProtection.create(at: sitesFileURL) { try? FileManager.default.removeItem(at: sitesFileURL) }
        logQueue.sync {
            siteTracker = SiteTracker(captureStart: captureStart)
            connectionLog = ConnectionLog(connectionsLogURL)
        }
        let timer = DispatchSource.makeTimerSource(queue: logQueue)
        timer.schedule(deadline: .now() + 2, repeating: 2, leeway: .milliseconds(500))
        timer.setEventHandler { [weak self] in self?.writeSites() }
        timer.resume()
        sitesTimer = timer
    }

    // Called on logQueue. Behind the packets that were relayed before the event, so the tracker knows the connection.
    private func log(_ event: ConnectionEvent) {
        guard let connectionLog, connectionLog.isNew(event) else { return }
        var event = event
        event.name = siteTracker?.note(event)
        connectionLog.append(event)
    }

    // Called on logQueue.
    private func writeSites() {
        guard let siteTracker, siteTracker.isDirty, let data = try? JSONEncoder().encode(siteTracker.snapshot(now: Date())) else { return }
        CaptureFileProtection.writeProtected(data, to: sitesFileURL)
    }

    // MARK: - Exchange recording

    /// Always empties exchanges.log for the new capture. Returns false when this capture is not recorded.
    private func openExchangeRecorder() -> Bool {
        if !CaptureFileProtection.create(at: exchangesLogURL) {
            // The previous capture's exchanges must never sit beside this capture's metadata.
            try? FileManager.default.removeItem(at: exchangesLogURL)
        }
        guard SharedSettings.exchangeRecordingEnabled else { return false }
        let profile = ExchangeLimits.profile(availableMemory: availableMemoryAtStart)
        var limits = profile
        limits.captureResponseBodies = SharedSettings.exchangeResponseBodies
        let recorder = ExchangeRecorder(fileURL: exchangesLogURL, limits: limits)
        do {
            try recorder.open()
        } catch {
            logger.error("exchange recording is off: \(String(describing: error), privacy: .private)")
            return false
        }
        exchangeLimitsName = profile == .small ? "small" : "standard"
        enqueueBudget.withLock { $0 = EnqueueBudget(limit: profile.queueBudget) }
        logQueue.sync { exchangeRecorder = recorder }
        return true
    }

    /// Only queues work on logQueue, so the relay never waits for recording.
    private func tlsEvents(recordingExchanges: Bool) -> TLSSessionEvents {
        guard recordingExchanges else {
            return TLSSessionEvents(
                decrypted: { [weak self] _, direction, data, meta in
                    guard direction == .request else { return }
                    self?.logQueue.async { self?.logDecryptedRequest(payload: data, domain: meta.sni) }
                },
                closed: { _, _, _ in }
            )
        }
        return TLSSessionEvents(
            decrypted: { [weak self] session, direction, data, meta in
                self?.enqueueChunk(session: session, direction: direction, data: data, meta: meta)
            },
            closed: { [weak self] session, meta, reason in
                self?.logQueue.async { self?.exchangeRecorder?.sessionClosed(session, meta: meta, reason: reason) }
            }
        )
    }

    private func enqueueChunk(session: UInt64, direction: HTTPDirection, data: Data, meta: TLSSessionMeta) {
        let cost = EnqueueBudget.cost(of: data.count, direction: direction)
        guard enqueueBudget.withLock({ $0.admit(cost: cost) }) else {
            let bytes = data.count
            logQueue.async { [weak self] in
                self?.exchangeRecorder?.recordGap(session: session, direction: direction, bytes: bytes, meta: meta)
            }
            return
        }
        logQueue.async { [weak self] in
            guard let self else { return }
            if direction == .request { self.logDecryptedRequest(payload: data, domain: meta.sni) }
            self.exchangeRecorder?.record(session: session, direction: direction, data: data, meta: meta)
            self.enqueueBudget.withLock { $0.release(cost: cost) }
        }
    }

    #if DEBUG
    /// The lowest reading during a download decides whether response bodies can be on by default.
    private func startMemoryLog() {
        let timer = DispatchSource.makeTimerSource(queue: logQueue)
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in
            self?.logger.debug("available memory: \(os_proc_available_memory()) bytes")
        }
        timer.resume()
        memoryLogTimer = timer
    }
    #endif

    // Decrypted requests are never written to the pcap, so they get their own D-n sequence and leave the frame counter alone.
    // Called on logQueue.
    private func logDecryptedRequest(payload: Data, domain: String) {
        let text = String(data: payload, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard let text, !text.isEmpty else { return }
        let entry = sequence.recordDecryptedRequest()
        let packet = PacketModel(
            frameNumber: entry.afterFrame,
            timestamp: Date(),
            sourceIP: "device",
            destinationIP: domain,
            sourcePort: nil,
            destinationPort: 443,
            protocolName: "HTTPS",
            length: payload.count,
            info: PacketModel.tlsDecryptedInfo,
            hexDump: PacketParser.hexText(payload),
            payloadText: text,
            direction: .outbound,
            isReconstructed: false,
            decryptedSequence: entry.sequence
        )
        packetLog.append(packet)
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        lifecycleQueue.async {
            self.stopped = true
            self.runningLock.withLock { $0 = false }
            #if DEBUG
            self.memoryLogTimer?.cancel()
            #endif
            self.sitesTimer?.cancel()
            self.pendingLANUpdate?.cancel()
            self.networkMonitor?.cancel()
            self.networkMonitor = nil
            self.forwarder?.stop()
            // The listener stops first so no datagram can reach handle() after the drain below.
            self.mdnsListener?.stop()

            // Drain in-flight log writes so every appendPacket is queued before the pcap is closed and counted.
            // The forwarder closed its sessions above, so their close events are already queued ahead of this block.
            var decryptedRequests = 0
            var exchangeCounts: [String: Any] = [:]
            var siteCounts: [String: Any] = [:]
            self.logQueue.sync {
                if let recorder = self.exchangeRecorder {
                    recorder.finishAll(reason: .tunnelStopped)
                    recorder.close()
                    exchangeCounts = ["exchanges": recorder.exchangesWritten, "lowMemoryEvents": recorder.lowMemoryEvents,
                                      "droppedChunks": recorder.droppedChunks, "exchangeWriteFailures": recorder.writeFailures]
                    self.exchangeRecorder = nil
                }
                if let tracker = self.siteTracker {
                    self.writeSites()
                    let last = tracker.snapshot(now: Date())
                    siteCounts = ["sites": last.sites.count, "sitesTruncated": last.sitesTruncated, "droppedFlows": last.droppedFlows]
                    self.siteTracker = nil
                    self.connectionLog?.close()
                    self.connectionLog = nil
                }
                self.packetLog.close()
                decryptedRequests = self.sequence.decryptedRequests
            }

            var meta = self.pcapWriter.stopCapture(
                deviceWiFiIP: self.lanInterfaceIPv4,
                tunnelIP: "100.64.0.1",
                decryptedRequests: decryptedRequests,
                lanRouteStatus: self.lanRouteStatus
            )
            meta["mdnsListener"] = self.mdnsListenerMeta()
            if let disclaimer = meta["disclaimer"] as? String {
                meta["disclaimer"] = disclaimer + " " + MDNSListenerMeta.disclaimerSentence
            }
            meta["state"] = "complete"
            meta["stopReason"] = reason.rawValue
            meta["unloggedPackets"] = self.unloggedPackets.withLock { $0 }
            meta["localDNSAnswers"] = self.forwarder?.localDNSAnswers ?? 0
            meta["availableMemoryAtStart"] = self.availableMemoryAtStart
            meta["availableMemoryAtStop"] = os_proc_available_memory()
            meta.merge(exchangeCounts) { _, new in new }
            meta.merge(siteCounts) { _, new in new }
            meta["exchangeLimits"] = self.exchangeLimitsName
            self.writeMeta(meta)
            completionHandler()
        }
    }

    /// iOS waits for the handler before the phone sleeps, so what was captured so far is put on disk first.
    override func sleep(completionHandler: @escaping () -> Void) {
        logQueue.async {
            self.packetLog.synchronize()
            self.exchangeRecorder?.flush()
            self.writeSites()
            self.pcapWriter.flush()
            completionHandler()
        }
    }

    private func writeMeta(_ meta: [String: Any]) {
        guard let data = try? JSONSerialization.data(withJSONObject: meta, options: .prettyPrinted) else { return }
        CaptureFileProtection.writeProtected(data, to: metaFileURL)
    }

    // MARK: - mDNS listener (docs/mdns-listener-scope.md section 2.3)

    /// Starts the multicast listener when the mDNS filter is on and the pcap opened; each datagram becomes a reconstructed frame through handle().
    private func startMDNSListener(pcapReady: Bool) {
        guard SharedSettings.captureFilterProtocols.contains("mDNS") else {
            setMDNSListenerStatus("disabled (mDNS filter off)")
            return
        }
        guard pcapReady else {
            setMDNSListenerStatus("not started (pcap unavailable)")
            return
        }
        let listener = BSDMDNSListener()
        mdnsListener = listener
        // Runs on the listener queue after an interface appeared or vanished; only the app-facing line changes, the session fallback stays lifecycleQueue-only.
        listener.onInterfacesChanged = { [weak self] reports in
            let summary = MDNSListenerMeta.statusSummary(reports)
            SharedSettings.mdnsListenerStatus = summary
            self?.logger.info("mDNS listener interfaces changed: \(summary, privacy: .public)")
        }
        listener.start { [weak self, weak listener] datagram, _ in
            // Either is nil only while the provider is being torn down, which is not a builder failure.
            guard let self, let listener else { return .discarded }
            guard let frame = MDNSFrameBuilder.frame(datagram) else { return .unbuildable }
            let direction: PacketDirection = listener.ownAddresses.contains(datagram.source) ? .outbound : .inbound
            self.handle(rawIP: frame, direction: direction, isReconstructed: true,
                        timestamp: datagram.timestamp, captureSource: .mdnsListener)
            return .frame
        }
        // The app's empty state keys off "listening on ...", which the summary keeps when any interface or family is listening.
        let summary = MDNSListenerMeta.statusSummary(listener.interfaces)
        setMDNSListenerStatus(summary)
        logger.info("mDNS listener: \(summary, privacy: .public)")
    }

    /// Records the session's status both for the app (SharedSettings) and for mdnsListenerMeta's fallback.
    private func setMDNSListenerStatus(_ status: String) {
        mdnsListenerStatusThisSession = status
        SharedSettings.mdnsListenerStatus = status
    }

    /// Uses the per-interface reports snapshotted inside stop() so the meta shows how the listener ran, not "stopped".
    private func mdnsListenerMeta() -> [String: Any] {
        guard let listener = mdnsListener else {
            // Without a status from this session the SharedSettings value is the previous session's, so write an explicit one.
            let status = mdnsListenerStatusThisSession ?? MDNSListenerMeta.notStartedStatus
            setMDNSListenerStatus(status)
            return MDNSListenerMeta.dictionary(notStarted: status)
        }
        return MDNSListenerMeta.dictionary(interfaces: listener.interfacesBeforeStop, stats: listener.stats)
    }
}
