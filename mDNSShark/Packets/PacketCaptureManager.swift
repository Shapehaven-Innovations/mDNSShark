// mDNSShark/Packets/PacketCaptureManager.swift
import Foundation
import NetworkExtension
import Combine

@MainActor
final class PacketCaptureManager: ObservableObject {
    @Published var packets: [PacketModel] = []
    @Published var isCapturing: Bool = false
    @Published var hasCapture: Bool = false
    // True only once the tunnel reports .disconnected, so deletion can't race the extension's final meta write.
    @Published private(set) var isTunnelDisconnected: Bool = true

    private var tunnelManager: NETunnelProviderManager?
    private var fileReadTimer: Timer?
    private var statusObserver: NSObjectProtocol?
    private var logOffset: UInt64 = 0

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

    init(container: URL? = nil) {
        let folder = container ?? FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: "group.beta.mDNSShark")
            ?? FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
        self.container = folder
        sharedFileURL = folder.appendingPathComponent("packets.log")
        pcapFileURL = folder.appendingPathComponent("capture.pcap")
        metaFileURL = folder.appendingPathComponent("capture-meta.json")
        exchangesLogURL = CaptureFileProtection.exchangesLogURL(in: folder)
    }

    func startCapture() {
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
        for url in [sharedFileURL, pcapFileURL, metaFileURL, exchangesLogURL] {
            try? FileManager.default.removeItem(at: url)
        }
        packets.removeAll()
        logOffset = 0
        hasCapture = false
    }

    /// Deletes exchanges.log when its capture is over seven days old. A capture can outlive the app, so the system is asked
    /// whether the tunnel runs, not only this object. `tunnelActive` replaces that question in tests.
    func purgeExpiredExchangesIfIdle(tunnelActive: (() async -> Bool)? = nil) async {
        guard isTunnelDisconnected, !isCapturing, FileManager.default.fileExists(atPath: exchangesLogURL.path) else { return }
        let isActive = if let tunnelActive { await tunnelActive() } else { await isTunnelActive() }
        // Checked again, because a capture can start while the system answers.
        guard !isActive, isTunnelDisconnected, !isCapturing else { return }
        CaptureFileProtection.purgeExpiredExchanges(in: container)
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
        if isCapturing { return true }
        let managers = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        return managers.contains { manager in
            switch manager.connection.status {
            case .connecting, .connected, .reasserting, .disconnecting:
                return true
            case .disconnected, .invalid:
                return false
            @unknown default:
                return false
            }
        }
    }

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
                    self.logOffset = 0
                    self.packets.removeAll()
                    self.startPolling()
                case .disconnected, .invalid:
                    self.isTunnelDisconnected = true
                    self.isCapturing = false
                    self.hasCapture = !self.packets.isEmpty
                    self.stopPolling()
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
        fileReadTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.poll() }
        }
    }

    private func stopPolling() {
        fileReadTimer?.invalidate()
        fileReadTimer = nil
    }

    // Reads only bytes past logOffset so the tunnel's open FileHandle is never disturbed.
    // Advances logOffset by the count of complete lines consumed (up to and including the
    // last newline). A partial final line (no trailing newline) stays for the next poll.
    private func poll() {
        guard let fh = try? FileHandle(forReadingFrom: sharedFileURL) else { return }
        defer { try? fh.close() }
        try? fh.seek(toOffset: logOffset)
        let newData = fh.readDataToEndOfFile()
        guard !newData.isEmpty else { return }

        let newline = UInt8(ascii: "\n")
        guard let lastNewlineIdx = newData.lastIndex(of: newline) else { return }
        let completeBytes = newData[newData.startIndex...lastNewlineIdx]
        logOffset += UInt64(completeBytes.count)

        let dec = JSONDecoder()
        // The tunnel writes fractional-second ISO8601; whole-second strings are still accepted.
        dec.dateDecodingStrategy = .custom { decoder in
            let c = try decoder.singleValueContainer()
            let str = try c.decode(String.self)
            if let d = Self.fractionalISO8601.date(from: str) ?? Self.wholeSecondISO8601.date(from: str) { return d }
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "Invalid ISO8601 date: \(str)")
        }
        let newPackets = completeBytes
            .split(separator: newline)
            .compactMap { slice -> PacketModel? in
                let data = Data(slice)
                guard !data.isEmpty else { return nil }
                return try? dec.decode(PacketModel.self, from: data)
            }
        if !newPackets.isEmpty {
            packets.append(contentsOf: newPackets)
            hasCapture = true
        }
    }
}
