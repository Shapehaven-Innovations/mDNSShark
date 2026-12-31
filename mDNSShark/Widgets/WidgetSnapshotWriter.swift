// mDNSShark/Widgets/WidgetSnapshotWriter.swift
import Combine
import Foundation
import WidgetKit
import WidgetSnapshot
import os

/// Decides whether a finished scan may replace the widget snapshot; a result that only reflects missing Local Network access never does.
enum WidgetSnapshotGuard {
    enum Verdict: Equatable { case write, keepPrevious }

    /// `permission` is this scan's own check (nil while unresolved); `requiresGrant` is set for a scan that ended with the app not active.
    static func verdict(deviceCount: Int, permission: LocalNetworkPermissionGate.Decision?, deniedBanner: Bool,
                        requiresGrant: Bool, hasPrevious: Bool) -> Verdict {
        if permission == .denied { return .keepPrevious }
        if deniedBanner, permission != .granted { return .keepPrevious }
        if requiresGrant, permission != .granted { return .keepPrevious }
        if deviceCount == 0, hasPrevious { return .keepPrevious }
        return .write
    }
}

/// What a snapshot write does with the Bluetooth summary: keep the previous one, drop it, or store a new one.
enum BluetoothSnapshotUpdate: Equatable {
    case keep
    case clear
    case set(BluetoothSummary)
}

/// Writes the App Group snapshot the widgets read, once per finished scan and again (debounced) when late enrichment lands.
@MainActor
final class WidgetSnapshotWriter {
    struct Input {
        var devices: [DiscoveredDevice]
        var status: (DiscoveredDevice) -> SecurityStatus
        var subnet: String?
        var localNetwork: LocalNetworkPermissionGate.Decision? = nil
        var localNetworkDeniedBanner = false
        var requiresConfirmedGrant = false
        var bluetooth: BluetoothSnapshotUpdate = .keep
        /// Nil keeps the ones already in the snapshot, unless that is from another network.
        var newDevices: [DeviceBrief]?
    }

    private let store: SnapshotStore?
    private let reload: (String) -> Void
    private let debounce: Duration
    private let now: () -> Date
    private let flagDefaults: UserDefaults
    private var rewriteTask: Task<Void, Never>?
    private let logger = Logger(subsystem: "com.mDNSShark", category: "WidgetSnapshotWriter")

    init(store: SnapshotStore?,
         reload: @escaping (String) -> Void = { WidgetCenter.shared.reloadTimelines(ofKind: $0) },
         debounce: Duration = .seconds(5),
         now: @escaping () -> Date = Date.init,
         flagDefaults: UserDefaults = SharedSettings.suite) {
        self.store = store
        self.reload = reload
        self.debounce = debounce
        self.now = now
        self.flagDefaults = flagDefaults
    }

    /// Appends a history sample for the scan that just ended, then writes and reloads every scan widget.
    /// A scan the guard rejects leaves the old snapshot to age into stale and only clears the widget spinner.
    func scanDidFinish(_ input: Input) {
        rewriteTask?.cancel()
        rewriteTask = nil
        guard let store else { return }
        guard Self.verdict(input, store: store) == .write else {
            logger.notice("Widget snapshot kept: scan ended without confirmed Local Network access or with no devices")
            ScanRequestFlag.clearRunning(in: flagDefaults)
            for kind in WidgetKind.all { reload(kind) }
            return
        }
        write(input, newScan: true)
    }

    /// Drops the devices and findings seeds and merges later changes; `bluetooth` is already seedless, so it passes through.
    static func rewriteTriggers<D: Publisher, F: Publisher, B: Publisher>(devices: D, findings: F, bluetooth: B) -> AnyPublisher<Void, Never>
    where D.Failure == Never, F.Failure == Never, B.Failure == Never {
        Publishers.Merge3(devices.dropFirst().map { _ in () }, findings.dropFirst().map { _ in () },
                          bluetooth.map { _ in () }).eraseToAnyPublisher()
    }

    /// Debounced; the closure is read after the delay and the write replaces the newest sample instead of adding one.
    func scheduleRewrite(_ input: @escaping @MainActor () -> Input?) {
        rewriteTask?.cancel()
        let delay = debounce
        rewriteTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self else { return }
            guard let store = self.store, case .loaded = store.loadSnapshot(), let value = input(),
                  Self.verdict(value, store: store) == .write else { return }
            self.write(value, newScan: false)
        }
    }

    private static func verdict(_ input: Input, store: SnapshotStore) -> WidgetSnapshotGuard.Verdict {
        var hasPrevious = false
        if case .loaded = store.loadSnapshot() { hasPrevious = true }
        return WidgetSnapshotGuard.verdict(deviceCount: input.devices.count, permission: input.localNetwork,
                                           deniedBanner: input.localNetworkDeniedBanner,
                                           requiresGrant: input.requiresConfirmedGrant, hasPrevious: hasPrevious)
    }

    private func write(_ input: Input, newScan: Bool) {
        guard let store else { return }
        var previous: WidgetSnapshot?
        if case .loaded(let snapshot) = store.loadSnapshot() { previous = snapshot }
        let snapshot = Self.makeSnapshot(input: input, previous: previous, now: now(), newScan: newScan)
        // Compared after trimming, the form the file holds, so an unchanged rewrite neither saves nor reloads.
        if previous == snapshot.trimmedToFit() { return }
        do {
            try store.save(snapshot)
        } catch {
            logger.error("Widget snapshot write failed: \(error.localizedDescription, privacy: .public)")
            return
        }
        for kind in WidgetKind.all { reload(kind) }
    }

    static func makeSnapshot(input: Input, previous: WidgetSnapshot?, now: Date, newScan: Bool) -> WidgetSnapshot {
        let devices = input.devices
        var counts = StatusCounts(total: devices.count, secure: 0, warning: 0, critical: 0, pending: 0)
        var typeCounts: [String: Int] = [:]
        for device in devices {
            switch input.status(device) {
            case .noFindings, .informational: counts.secure += 1
            case .warning: counts.warning += 1
            case .critical: counts.critical += 1
            case .pending: counts.pending += 1
            case .notChecked: counts.notChecked += 1
            case .accepted: counts.accepted += 1
            }
            if let type = device.typeText { typeCounts[type, default: 0] += 1 }
        }

        let newDevices = input.newDevices ?? (previous?.subnet == input.subnet ? previous?.newDevices : nil) ?? []

        var history = previous?.history ?? []
        if newScan || history.isEmpty {
            history = WidgetSnapshot.appending(ScanSample(at: now, counts: counts), to: history)
        } else {
            history[history.count - 1].counts = counts
        }

        let bluetooth: BluetoothSummary?
        switch input.bluetooth {
        case .keep: bluetooth = previous?.bluetooth
        case .clear: bluetooth = nil
        case .set(let summary): bluetooth = summary
        }

        return WidgetSnapshot(version: WidgetSnapshot.schemaVersion,
                              scannedAt: newScan ? now : (previous?.scannedAt ?? now),
                              subnet: input.subnet, counts: counts, typeCounts: typeCounts, history: history,
                              newDevices: newDevices, bluetooth: bluetooth)
    }
}
