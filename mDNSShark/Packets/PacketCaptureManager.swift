// mDNSShark/Packets/PacketCaptureManager.swift
import Foundation
import NetworkExtension
import Combine

@MainActor
final class PacketCaptureManager: ObservableObject {
    @Published var packets: [PacketModel] = []
    /// Which name each address had in this capture; always set before the packets it came from.
    private(set) var names = PacketNames()
    /// The DNS queries and answers of this capture; set before the packets they came from.
    private(set) var dns = DNSTimings()
    /// What iOS measured on this capture's TCP connections.
    @Published private(set) var connections = ConnectionStats()
    @Published var isCapturing: Bool = false
    @Published var hasCapture: Bool = false
    // True only once the tunnel reports .disconnected, so deletion can't race the extension's final meta write.
    @Published private(set) var isTunnelDisconnected: Bool = true
    /// The last capture is still being read from its files, which takes seconds for a large one.
    @Published private(set) var isRestoring = false

    /// The paired requests and responses of the same capture.
    let exchanges: ExchangeStore
    /// The sites the same capture contacted.
    let sites: SiteStore

    private var tunnelManager: NETunnelProviderManager?
    private var fileReadTimer: Timer?
    private var statusObserver: NSObjectProtocol?
    private var logOffset: UInt64 = 0
    private var connectionsOffset: UInt64 = 0
    /// Changes whenever another capture takes over or files are deleted, so a slow read started before never publishes.
    private var generation = 0
    private var isReading = false

    // Shared formatters so polling does not allocate two per decoded packet. ISO8601DateFormatter is documented thread safe and these are never mutated.
    private nonisolated(unsafe) static let fractionalISO8601: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    private nonisolated(unsafe) static let wholeSecondISO8601 = ISO8601DateFormatter()

    /// The folder shared with the packet tunnel; tests pass their own.
    private let container: URL
    private let sharedFileURL: URL
    private let pcapFileURL: URL
    private let metaFileURL: URL
    private let exchangesLogURL: URL
    private let connectionsLogURL: URL

    init(container: URL? = nil) {
        let folder = container ?? FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.beta.mDNSShark")
            ?? FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        self.container = folder
        exchanges = ExchangeStore(container: folder)
        sites = SiteStore(container: folder)
        sharedFileURL = folder.appendingPathComponent("packets.log")
        pcapFileURL = folder.appendingPathComponent("capture.pcap")
        metaFileURL = folder.appendingPathComponent("capture-meta.json")
        exchangesLogURL = CaptureFileProtection.exchangesLogURL(in: folder)
        connectionsLogURL = ConnectionEvent.fileURL(in: folder)
    }

    enum LaunchTunnel { case stopped, running }

    /// After a relaunch: shows the last capture from its files, or joins a tunnel that is still running.
    /// `tunnel` replaces the question to the system in tests.
    func restoreLastCapture(tunnel: (() async -> LaunchTunnel)? = nil) async {
        guard packets.isEmpty, !isCapturing, isTunnelDisconnected else { return }
        isRestoring = FileManager.default.fileExists(atPath: sharedFileURL.path)
        defer { isRestoring = false }
        let started = generation
        let state = if let tunnel { await tunnel() } else { await joinRunningTunnel() }
        // A capture started while the system answered wins.
        guard started == generation, !isCapturing else { return }
        if connectionsOffset == 0, let saved = SavedConnectionStats.load(in: container) { (connections, connectionsOffset) = (saved.stats, saved.offset) }
        switch state {
        case .running:
            isTunnelDisconnected = false
            isCapturing = true
            startPolling()
            await poll()
        case .stopped:
            await poll()
            guard started == generation, !isCapturing else { return }
            if exportURLs() != nil { hasCapture = true }   // poll() covers packets and sites
        }
    }

    private func joinRunningTunnel() async -> LaunchTunnel {
        let started = generation
        let managers = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        guard let running = managers.first(where: { Self.isActive($0.connection.status) }), started == generation else { return .stopped }
        tunnelManager = running
        observeVPNStatus()
        return .running
    }

    private nonisolated static func isActive(_ status: NEVPNStatus) -> Bool {
        switch status {
        case .connecting, .connected, .reasserting, .disconnecting: return true
        case .disconnected, .invalid: return false
        @unknown default: return false
        }
    }

    func startCapture() {
        generation += 1
        isRestoring = false
        configureVPN { [weak self] error in
            guard let self else { return }
            if let error { print("VPN config error: \(error)"); return }
            self.observeVPNStatus()
            do {
                try self.tunnelManager?.connection.startVPNTunnel()
                self.isTunnelDisconnected = false
            } catch { print("VPN start error: \(error)") }
        }
    }

    // The status observer stays installed so it can flip isTunnelDisconnected once the stop completes.
    func stopCapture() {
        if let status = tunnelManager?.connection.status, status != .disconnected, status != .invalid {
            isTunnelDisconnected = false
        }
        tunnelManager?.connection.stopVPNTunnel()
        isCapturing = false
        hasCapture = !packets.isEmpty
        stopPolling()
    }

    func exportURLs() -> (pcap: URL, meta: URL)? {
        guard FileManager.default.fileExists(atPath: pcapFileURL.path) else { return nil }
        return (pcapFileURL, metaFileURL)
    }

    /// Removes the on-device capture files and clears the in-memory packet list.
    func deleteCapture() {
        guard isTunnelDisconnected else { return }
        for url in [sharedFileURL, pcapFileURL, metaFileURL, exchangesLogURL, connectionsLogURL,
                    SiteSnapshot.fileURL(in: container), SavedConnectionStats.fileURL(in: container)] {
            try? FileManager.default.removeItem(at: url)
        }
        generation += 1
        packets.removeAll()
        names = PacketNames()
        dns = DNSTimings()
        connections = ConnectionStats()
        logOffset = 0
        connectionsOffset = 0
        exchanges.clear()
        sites.clear()
        hasCapture = false
    }

    /// Deletes exchanges.log when its capture is over seven days old. A capture can outlive the app, so the system is asked
    /// whether the tunnel runs, not only this object. `tunnelActive` replaces that question in tests.
    func purgeExpiredExchangesIfIdle(tunnelActive: (() async -> Bool)? = nil) async {
        guard isTunnelDisconnected, !isCapturing, FileManager.default.fileExists(atPath: exchangesLogURL.path) else { return }
        let isActive = if let tunnelActive { await tunnelActive() } else { await isTunnelActive() }
        // Checked again, because a capture can start while the system answers.
        guard !isActive, isTunnelDisconnected, !isCapturing else { return }
        if CaptureFileProtection.purgeExpiredExchanges(in: container) { exchanges.clear() }
    }

    /// Authoritative check for whether the capture tunnel is (or is about
    /// to be) routing this device's traffic. `isCapturing` alone isn't
    /// enough: it's only flipped by the VPN status observer that
    /// `startCapture()` installs, so it reads `false` if the app relaunches
    /// while a previous session's tunnel is still connected, and during the
    /// `.connecting` window before the observer's first `.connected` event.
    /// Used to gate the threat-data refresh, whose request would otherwise
    /// get routed into the app's own capture tunnel (see PacketTunnelProvider's
    /// unconditional `includedRoutes = [NEIPv4Route.default()]`) and
    /// potentially intercepted by its own TLSInterceptor.
    func isTunnelActive() async -> Bool {
        if isCapturing || isOwnTunnelActive { return true }
        let managers = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        return managers.contains { Self.isActive($0.connection.status) }
    }

    /// Stops the capture tunnel, also one that an earlier launch of the app started. False when it still runs after 15 seconds.
    func stopAnyTunnel() async -> Bool {
        if tunnelManager != nil { stopCapture() }
        for _ in 0..<30 {
            // An unreadable list says nothing about the tunnel, so it does not count as stopped.
            if let managers = try? await NETunnelProviderManager.loadAllFromPreferences() {
                let running = managers.filter { Self.isActive($0.connection.status) }
                if running.isEmpty, !isCapturing, !isOwnTunnelActive { return true }
                for manager in running where manager.connection.status != .disconnecting { manager.connection.stopVPNTunnel() }
            }
            guard (try? await Task.sleep(for: .milliseconds(500))) != nil else { return false }
        }
        return false
    }

    private var isOwnTunnelActive: Bool { tunnelManager.map { Self.isActive($0.connection.status) } ?? false }

    /// True once the user has installed the capture profile, connected or not. Only reads; it never installs or asks.
    func isTunnelInstalled() async -> Bool {
        !((try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []).isEmpty
    }

    // MARK: - VPN status observation

    private func observeVPNStatus() {
        removeStatusObserver()
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: tunnelManager?.connection,
            queue: .main
        ) { [weak self] _ in
            // Task { @MainActor } required: this closure is @Sendable but accesses @MainActor state.
            Task { @MainActor [weak self] in
                guard let self else { return }
                switch self.tunnelManager?.connection.status {
                case .connected:
                    self.isTunnelDisconnected = false
                    self.isCapturing = true
                    self.generation += 1
                    self.logOffset = 0
                    self.packets.removeAll()
                    self.names = PacketNames()
                    self.dns = DNSTimings()
                    self.connections = ConnectionStats()
                    self.connectionsOffset = 0
                    self.exchanges.clear()
                    self.sites.clear()
                    self.startPolling()
                case .disconnected, .invalid:
                    self.isTunnelDisconnected = true
                    self.isCapturing = false
                    self.hasCapture = !self.packets.isEmpty
                    self.stopPolling()
                    // The extension's last lines were written after the last timer read.
                    await self.poll()
                default: break
                }
            }
        }
    }

    private func removeStatusObserver() {
        if let obs = statusObserver { NotificationCenter.default.removeObserver(obs) }
        statusObserver = nil
    }

    // MARK: - VPN configuration

    // Bundle ID churned across recent builds (org.ShapehavenInnovations.* -> beta.mDNSShark.*).
    // Devices that installed a build from that window have a stale NETunnelProviderManager
    // saved in Settings pointing at a providerBundleIdentifier that no longer exists on disk,
    // which iOS surfaces as "must be updated by the developer". Detect and replace it instead
    // of reusing it.
    private nonisolated static let expectedProviderBundleIdentifier = "beta.mDNSShark.PacketTunnel"

    // Called once at app launch (see AppCoordinator.init) so the stale-config case above
    // doesn't require the user to ever open the Packets tab to get fixed. Deliberately
    // remove-only: removeFromPreferences doesn't prompt the user, but saveToPreferences
    // does ("Allow 'mDNSShark' to add VPN configurations"), so this never calls save and
    // never creates a config for a device that doesn't have one yet - that stays gated
    // behind the user tapping Start Capture in configureVPN below.
    func healStaleVPNConfigIfNeeded() {
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            for manager in managers ?? [] {
                let proto = manager.protocolConfiguration as? NETunnelProviderProtocol
                guard proto?.providerBundleIdentifier != Self.expectedProviderBundleIdentifier else { continue }
                manager.removeFromPreferences { _ in }
            }
        }
    }

    private func configureVPN(completion: @escaping (Error?) -> Void) {
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
            if let error { completion(error); return }

            func saveFreshManager() {
                let manager = NETunnelProviderManager()
                let proto = NETunnelProviderProtocol()
                proto.providerBundleIdentifier = Self.expectedProviderBundleIdentifier
                proto.serverAddress = "127.0.0.1"
                proto.includeAllNetworks = false
                // Must stay false: with it on, all internet traffic stops ~1s after start (verified on-device).
                proto.enforceRoutes = false
                // No-op while both flags above are false, kept inverted so a future enforceRoutes change cannot silently exclude the LAN.
                proto.excludeLocalNetworks = !SharedSettings.includeAllNetworksInCapture
                manager.protocolConfiguration = proto
                manager.localizedDescription = "Packet Capture Tunnel"
                manager.isEnabled = true
                manager.saveToPreferences { error in
                    if let error { completion(error); return }
                    manager.loadFromPreferences { error in
                        Task { @MainActor [weak self] in
                            self?.tunnelManager = manager
                            completion(error)
                        }
                    }
                }
            }

            guard let existing = managers?.first else {
                saveFreshManager()
                return
            }

            let existingProto = existing.protocolConfiguration as? NETunnelProviderProtocol
            guard existingProto?.providerBundleIdentifier == Self.expectedProviderBundleIdentifier else {
                existing.removeFromPreferences { _ in
                    // Proceed with a fresh manager even if removal failed.
                    saveFreshManager()
                }
                return
            }

            existing.isEnabled = true
            // Mirrors saveFreshManager(), re-applied on every start because an older saved config may differ.
            existingProto?.includeAllNetworks = false
            existingProto?.enforceRoutes = false  // see saveFreshManager()
            existingProto?.excludeLocalNetworks = !SharedSettings.includeAllNetworksInCapture
            existing.saveToPreferences { error in
                if let error { completion(error); return }
                existing.loadFromPreferences { error in
                    Task { @MainActor [weak self] in
                        self?.tunnelManager = existing
                        completion(error)
                    }
                }
            }
        }
    }

    // MARK: - Polling

    private func startPolling() {
        stopPolling()
        fileReadTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self, !self.isReading else { return }
                await self.poll()
            }
        }
    }

    private func stopPolling() {
        fileReadTimer?.invalidate()
        fileReadTimer = nil
    }

    // Reads only bytes past logOffset, off the main thread: at launch or after a long lock that can be tens of megabytes.
    private func poll() async {
        // The running read covers this one, except when it belongs to an older capture and will be thrown away.
        while isReading { try? await Task.sleep(for: .milliseconds(50)) }
        isReading = true
        defer { isReading = false }
        let started = generation, offset = logOffset, url = sharedFileURL
        await exchanges.readNew()
        await sites.readNew()
        let connectionsURL = connectionsLogURL, connectionsStart = connectionsOffset
        let (newEvents, connectionsEnd) = await Task.detached(priority: .userInitiated) { Self.readConnections(connectionsURL, from: connectionsStart) }.value
        let (newPackets, newNames, newDNS, end) = await Task.detached(priority: .userInitiated) { Self.readPackets(url, from: offset) }.value
        guard started == generation else { return }
        logOffset = end
        connectionsOffset = connectionsEnd
        if !newEvents.isEmpty {
            connections.add(newEvents, ownScan: ScanTrafficLedger.shared.hasProbes ? ScanTrafficLedger.shared.filter() : nil)
            SavedConnectionStats.save(connections, offset: connectionsEnd, in: container)
        }
        if !newPackets.isEmpty {
            names.merge(newNames)
            dns.add(newDNS)
            packets.append(contentsOf: newPackets)
            hasCapture = true
        }
        // The protocol filter can leave a capture with sites and no packets; Delete must be offered for it too.
        if sites.snapshot?.sites.isEmpty == false { hasCapture = true }
    }

    private nonisolated static func readConnections(_ url: URL, from offset: UInt64) -> ([ConnectionEvent], UInt64) {
        let decoder = JSONDecoder()
        var events: [ConnectionEvent] = []
        let end = LineFile.read(url, from: offset) { line, _ in
            if let event = try? decoder.decode(ConnectionEvent.self, from: line) { events.append(event) }
        }
        return (events, end)
    }

    private nonisolated static func readPackets(_ url: URL, from offset: UInt64) -> ([PacketModel], PacketNames, [DNSEvent], UInt64) {
        let decoder = JSONDecoder()
        // The tunnel writes fractional-second ISO8601; whole-second strings are still accepted.
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let text = try container.decode(String.self)
            if let date = fractionalISO8601.date(from: text) ?? wholeSecondISO8601.date(from: text) { return date }
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid ISO8601 date: \(text)")
        }
        var packets: [PacketModel] = [], names = PacketNames(), dns: [DNSEvent] = []
        let end = LineFile.read(url, from: offset) { line, _ in
            if let packet = try? decoder.decode(PacketModel.self, from: line) {
                packets.append(packet)
                names.add(packet)
                if let event = DNSEvent(packet) { dns.append(event) }
            }
        }
        return (packets, names, dns, end)
    }
}
