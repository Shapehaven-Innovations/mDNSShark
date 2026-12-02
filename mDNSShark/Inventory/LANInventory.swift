// mDNSShark/Inventory/LANInventory.swift
import Foundation
import Combine
import os

/// Owns the saved LAN records and publishes which record each live row belongs to.
/// Writes happen only from `connect(to:)`'s wiring: when a scan finishes, and after a debounce for late evidence while idle.
@MainActor
final class LANInventory: ObservableObject {
    /// What matched a row to its record, for the detail screen.
    enum MatchKind: Equatable { case mac, host, ip }

    @Published private(set) var records: [LANRecord] = []
    /// Row id to what reconcile decided for it in the last pass.
    @Published private(set) var bindings: [UUID: LANBinding] = [:]
    @Published private(set) var matchedBy: [UUID: MatchKind] = [:]
    @Published private(set) var suggestions: [LANSuggestion] = []
    /// True when the last pass could not read MACs from the ARP table.
    @Published private(set) var macsHidden = false

    let store: LANInventoryStore
    var isWritable: Bool { store.isWritable }
    private let debounce: Duration
    private var lateTask: Task<Void, Never>?
    private var cancellables = Set<AnyCancellable>()
    private let logger = Logger(subsystem: "com.mDNSShark", category: "LANInventory")

    init(store: LANInventoryStore, debounce: Duration = .seconds(2)) {
        self.store = store
        self.debounce = debounce
        store.load()
        records = store.records
    }

    /// The record a live row is bound to; held, ambiguous and unmatched rows have none.
    func record(forRow id: UUID) -> LANRecord? {
        guard case .record(let recordID)? = bindings[id] else { return nil }
        return records.first { $0.id == recordID }
    }

    /// Wires the scan's end and its late evidence to the inventory. `requiresGrant` is true when the app is not active.
    func connect(to vm: NetworkScanViewModel, requiresGrant: @escaping () -> Bool) {
        func input() -> LANScanInput? {
            // Same permission rule as the widget snapshot: a denied or unconfirmed Local Network scan writes nothing.
            guard WidgetSnapshotGuard.verdict(deviceCount: vm.devices.count, permission: vm.scanPermissionDecision,
                                              deniedBanner: vm.isLocalNetworkDenied, requiresGrant: requiresGrant(),
                                              hasPrevious: false) == .write else { return nil }
            return vm.lanScanInput()
        }
        vm.scanFinished
            .sink { [weak self] in MainActor.assumeIsolated { self?.scanDidFinish(input()) } }
            .store(in: &cancellables)
        Publishers.Merge(vm.$devices.dropFirst().map { _ in () }, vm.evidenceChanged)
            .sink { [weak self, weak vm] _ in
                MainActor.assumeIsolated {
                    self?.scheduleLateCommit {
                        guard let vm, !vm.isScanning, !vm.scanner.isScanning else { return nil }
                        return input()
                    }
                }
            }
            .store(in: &cancellables)
    }

    func scanDidFinish(_ input: LANScanInput?) {
        lateTask?.cancel()
        lateTask = nil
        if let input { commit(input) }
    }

    /// Runs `input` after the debounce and saves what it returns; a newer call replaces a pending one.
    func scheduleLateCommit(_ input: @escaping @MainActor () -> LANScanInput?) {
        lateTask?.cancel()
        let delay = debounce
        lateTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self, let value = input() else { return }
            self.commit(value)
        }
    }

    private func commit(_ input: LANScanInput) {
        guard store.isWritable, !input.observations.isEmpty else { return }
        let result = LANMatcher.reconcile(input.observations, records: store.records, network: input.network)
        if result.records != store.records {
            do { try store.replace(with: result.records) } catch {
                logger.error("Saved devices write failed: \(error.localizedDescription, privacy: .public)")
                return
            }
        }
        records = store.records
        bindings = result.bindings
        suggestions = result.suggestions
        macsHidden = input.macsHidden
        matchedBy = Self.matchKinds(input.observations, bindings: result.bindings, records: records)
    }

    /// MAC when a saved MAC is among the row's, else host name when a saved host is, else the address.
    static func matchKinds(_ observations: [LANObservation], bindings: [UUID: LANBinding], records: [LANRecord]) -> [UUID: MatchKind] {
        var out: [UUID: MatchKind] = [:]
        for o in observations {
            guard case .record(let id)? = bindings[o.rowID], let record = records.first(where: { $0.id == id }) else { continue }
            let macs = Set(o.macs.compactMap(LANMatcher.normalizeMAC))
            let hosts = Set(o.hostNames.compactMap(LANMatcher.normalizeHost))
            func has(_ kind: LANIdentifierKind, _ keys: Set<String>) -> Bool {
                record.identifiers.contains { id in
                    guard id.kind == kind else { return false }
                    return (kind == .mac ? LANMatcher.normalizeMAC(id.value) : LANMatcher.normalizeHost(id.value)).map(keys.contains) ?? false
                }
            }
            out[o.rowID] = has(.mac, macs) ? .mac : has(.host, hosts) ? .host : .ip
        }
        return out
    }
}
