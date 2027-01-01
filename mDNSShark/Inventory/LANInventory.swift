// mDNSShark/Inventory/LANInventory.swift
import Foundation
import Combine
import os

/// Owns the saved LAN records and publishes which record each live row belongs to.
/// Writes happen only from `connect(to:)`'s wiring: when a scan finishes, and after a debounce for late evidence while idle.
@MainActor
final class LANInventory: ObservableObject {
    /// What "Delete all saved devices" did; the saved devices go first, so a failure there leaves the history too.
    enum DeleteAllResult: Equatable { case done, nothingDeleted, historyKept }

    /// What matched a row to its record, for the detail screen.
    enum MatchKind: Equatable { case mac, host, ip }

    @Published private(set) var records: [LANRecord] = [] { didSet { if records != oldValue { changes.send() } } }
    /// Row id to what reconcile decided for it in the last pass.
    @Published private(set) var bindings: [UUID: LANBinding] = [:] { didSet { if bindings != oldValue { changes.send() } } }
    @Published private(set) var matchedBy: [UUID: MatchKind] = [:]
    @Published private(set) var suggestions: [LANSuggestion] = []
    /// Row id to the records it could be but was not matched to, from the last pass.
    @Published private(set) var ambiguousCandidates: [UUID: [UUID]] = [:]
    /// True when the last pass could not read MACs from the ARP table.
    @Published private(set) var macsHidden = false
    /// The network the last pass ran on, nil when it had none.
    @Published private(set) var currentNetwork: LANNetwork?
    /// False until a pass has decided bindings, so no row is called offline before then.
    @Published private(set) var hasDecidedBindings = false
    /// Row id to the record a read-only match found while a scan runs, for rows no pass has decided yet. Never written to disk.
    @Published private(set) var provisional: [UUID: UUID] = [:] { didSet { if provisional != oldValue { changes.send() } } }
    /// Rows that showed a read-only match which is gone, so they show no saved fields instead of keeping the old ones.
    private var droppedProvisional = Set<UUID>()

    /// Every recorded scan, oldest first.
    @Published private(set) var historyEntries: [LANScanEntry] = []
    /// False while the stored history is still being read, when an empty list means nothing yet.
    @Published private(set) var historyLoaded = false

    /// Fires after records or bindings change, so the scan view model can refresh the saved fields on its rows.
    let changes = PassthroughSubject<Void, Never>()
    /// Records folded into another one, old id to new, for what is kept by record elsewhere.
    let recordsAbsorbed = PassthroughSubject<[UUID: UUID], Never>()
    let store: LANInventoryStore
    let history: LANChangeStore
    var isWritable: Bool { store.isWritable }
    /// Where the map's pins are kept.
    private let defaults: UserDefaults
    private let debounce: Duration
    private var lateTask: Task<Void, Never>?
    private var provisionalTask: Task<Void, Never>?
    private let provisionalDelay: Duration
    private weak var scanVM: NetworkScanViewModel?
    /// Rows forgotten or deleted since the last scan started; their evidence is left out of commits so the record is not recreated.
    private var suppressedRows = Set<UUID>()
    private var cancellables = Set<AnyCancellable>()
    private let logger = Logger(subsystem: "com.mDNSShark", category: "LANInventory")

    /// `history` defaults to a file beside the saved devices.
    init(store: LANInventoryStore, history: LANChangeStore? = nil, debounce: Duration = .seconds(2), provisionalDelay: Duration = .milliseconds(300),
         defaults: UserDefaults = .standard) {
        self.defaults = defaults
        self.store = store
        self.history = history ?? LANChangeStore(fileURL: store.fileURL.deletingLastPathComponent().appendingPathComponent("changes.json"))
        self.debounce = debounce
        self.provisionalDelay = provisionalDelay
        store.load()
        records = store.records
        dropMissingPins()
        self.history.startLoading { [weak self] in
            guard let self else { return }
            self.historyEntries = self.history.entries
            self.historyLoaded = true
        }
    }

    // MARK: change history

    /// The newest recorded scan, nil when it was on another network than the current one.
    var latestEntry: LANScanEntry? {
        guard let currentNetwork, let newest = historyEntries.last, LANMatcher.compatible(newest.network, currentNetwork) else { return nil }
        return newest
    }

    /// The live rows that the newest scan found for the first time.
    var newRowIDs: Set<UUID> {
        let new = Set((latestEntry?.events ?? []).filter { $0.kind == .firstSeen }.map(\.recordID))
        guard !new.isEmpty else { return [] }
        return Set(bindings.filter { if case .record(let id) = $0.value { new.contains(id) } else { false } }.keys)
    }

    /// The last recorded change of one device, with the scan it was found in.
    func lastChange(forRecord id: UUID) -> (event: LANChangeEvent, scannedAt: Date)? {
        for entry in historyEntries.reversed() {
            if let event = entry.events.last(where: { $0.recordID == id }) { return (event, entry.startedAt) }
        }
        return nil
    }

    /// Why change history is not kept, nil while it is.
    var historyNotice: String? {
        switch history.unavailable {
        case .unreadable: return "Change history cannot be saved because its file could not be read."
        case .newerSchema: return "Change history was written by a newer version of mDNSShark, so it cannot be shown or saved."
        case nil: return nil
        }
    }

    /// Row id to the certificates that differ from the ones seen before the latest scan.
    var certificateChangesByRow: [UUID: [CertificateChange]] {
        guard let events = latestEntry?.events.filter({ $0.kind == .certificateChanged }), !events.isEmpty else { return [:] }
        let changed = Dictionary(grouping: events, by: \.recordID)
            .mapValues { $0.compactMap { e in e.port.map { CertificateChange(port: $0, identityChanged: e.identityChanged) } } }
        return bindings.compactMapValues { binding in
            guard case .record(let id) = binding else { return nil }
            return changed[id]
        }
    }

    private func recordHistory(_ input: LANScanInput, live: [LANObservation], ambiguous: [UUID: [UUID]]) {
        guard let network = input.network, !network.subnet.isEmpty, let startedAt = live.first?.seenAt else { return }
        let scan = LANChangeDiff.Scan(startedAt: startedAt, network: network, wifi: input.wifi, isShort: input.isShort, observations: live,
                                      bindings: bindings, ambiguousCandidates: ambiguous)
        updateHistory { try $0.upsert(LANChangeDiff.entry(for: scan, records: records, history: $0.entries), keeping: Set(records.map(\.id))) }
    }

    private func updateHistory(_ change: (LANChangeStore) throws -> Void) {
        // The change is worked out from the stored scans, so they must be there first.
        history.finishLoading()
        let before = history.revision
        do { try change(history) } catch {
            logger.error("Change history write failed: \(error.localizedDescription, privacy: .public)")
        }
        if history.revision != before { historyEntries = history.entries }
    }

    /// Hands the history and the pins of folded records to the records that took them in. Runs before the next history entry is
    /// saved, which forgets every record that no longer exists.
    private func follow(_ absorbed: [UUID: UUID]) {
        guard !absorbed.isEmpty else { return }
        updateHistory { try $0.remap(absorbed) }
        updatePins { $0.follow(absorbed) }
        recordsAbsorbed.send(absorbed)
    }

    /// Drops pins of records that no longer exist. An empty list only counts when the user emptied it, since a file that failed to
    /// load is empty too.
    private func dropMissingPins(emptiedByUser: Bool = false) {
        guard store.isWritable, emptiedByUser || !records.isEmpty else { return }
        let ids = Set(records.map(\.id))
        updatePins { $0.keep(records: ids) }
    }

    private func updatePins(_ change: (inout TopologyPins) -> Void) {
        let raw = defaults.string(forKey: TopologyPins.storageKey) ?? ""
        let before = TopologyPins(raw: raw)
        var pins = before
        change(&pins)
        if pins != before || pins.isEmpty != raw.isEmpty { defaults.set(pins.raw, forKey: TopologyPins.storageKey) }
    }

    /// The record a live row is bound to; held, ambiguous and unmatched rows have none.
    func record(forRow id: UUID) -> LANRecord? {
        guard case .record(let recordID)? = bindings[id] else { return nil }
        return records.first { $0.id == recordID }
    }

    /// The same record's id, also from the read-only match while a scan runs.
    func recordID(forRow id: UUID) -> UUID? {
        bindings[id] == nil ? provisional[id] : record(forRow: id)?.id
    }

    /// The phone's network: the last pass's while it still has this address range, else the range alone.
    func network(forCIDR cidr: String) -> LANNetwork? {
        if let currentNetwork, currentNetwork.subnet == cidr { return currentNetwork }
        return cidr == "Unknown" ? nil : LANNetwork(subnet: cidr)
    }

    /// What a row shows from its record: the saved fields, nothing, or "keep what you had" before any pass decided it.
    func overlay(forRow id: UUID) -> LANOverlay {
        guard let binding = bindings[id] else {
            // Mid-scan, a read-only match shows the saved fields until the scan's end decides the row.
            if let recordID = provisional[id], let record = records.first(where: { $0.id == recordID }) { return .saved(LANSaved(record: record)) }
            return droppedProvisional.contains(id) ? .none : .undecided
        }
        guard case .record(let recordID) = binding, let record = records.first(where: { $0.id == recordID }) else { return .none }
        return .saved(LANSaved(record: record))
    }

    // MARK: editing

    /// Why a row cannot be edited, or `.available`. Cheap enough for a view body.
    func editAvailability(forRow id: UUID) -> LANEditAvailability {
        switch store.unavailable {
        case .unreadable: return .disabled("Saved devices cannot be changed because the saved file could not be read.")
        case .newerSchema: return .disabled("Saved devices were written by a newer version of mDNSShark, so they cannot be changed.")
        case nil: break
        }
        switch bindings[id] {
        case .ambiguous: return .disabled("More than one saved device matches this one, so it cannot be edited.")
        case .held: return .disabled("This address belongs to a saved device that is known by name or MAC address, so it cannot be edited here.")
        default: return .available
        }
    }

    /// Saves the user's fields for a row, creating its record once from the current scan if it has none.
    /// `input` defaults to the connected scan's current evidence.
    @discardableResult
    func save(_ edit: LANEdit, forRow rowID: UUID, input: LANScanInput? = nil) -> Result<Void, LANEditError> {
        if case .disabled(let reason) = editAvailability(forRow: rowID) { return .failure(.disabled(reason)) }
        var entered: String?
        let typed = edit.enteredMAC.trimmingCharacters(in: .whitespacesAndNewlines)
        if !typed.isEmpty {
            guard let normalized = LANMatcher.normalizeMAC(typed) else { return .failure(LANEditError.forMAC(typed)) }
            entered = normalized
        }
        // Nothing to change and nothing to create. A row showing a read-only match mid-scan still has a record to clear.
        if record(forRow: rowID) == nil, provisional[rowID] == nil, edit.isEmpty { return .success(()) }
        return update(rowID: rowID, input: input) { Self.apply(edit, entered: entered, to: &$0) }
    }

    /// Sets or clears (nil) a row's FCC ID, creating its record from the current scan if it has none.
    @discardableResult
    func setFCCID(_ fccID: String?, isModule: Bool, forRow rowID: UUID, input: LANScanInput? = nil) -> Result<Void, LANEditError> {
        if case .disabled(let reason) = editAvailability(forRow: rowID) { return .failure(.disabled(reason)) }
        if record(forRow: rowID) == nil, provisional[rowID] == nil, fccID == nil { return .success(()) }
        return update(rowID: rowID, input: input) { Self.apply(fccID: fccID, isModule: isModule, to: &$0) }
    }

    /// The same for a record with no live row.
    @discardableResult
    func setFCCID(_ fccID: String?, isModule: Bool, forRecord id: UUID) -> Result<Void, LANEditError> {
        if case .disabled(let reason) = editAvailability(forRow: UUID()) { return .failure(.disabled(reason)) }
        var recs = store.records
        guard let index = recs.firstIndex(where: { $0.id == id }) else { return .failure(.nothingToSaveAgainst) }
        Self.apply(fccID: fccID, isModule: isModule, to: &recs[index])
        do { try store.replace(with: recs) } catch {
            logger.error("Saved devices write failed: \(error.localizedDescription, privacy: .public)")
            return .failure(.disabled("The change could not be saved."))
        }
        records = store.records
        return .success(())
    }

    private static func apply(fccID: String?, isModule: Bool, to record: inout LANRecord) {
        record.fccID = fccID
        record.fccIsModule = fccID != nil && isModule ? true : nil
    }

    private func update(rowID: UUID, input: LANScanInput?, change: (inout LANRecord) -> Void) -> Result<Void, LANEditError> {
        var recs = store.records
        var recordID: UUID?
        var createdFrom: LANObservation?
        var absorbed: [UUID: UUID] = [:]
        if case .record(let id)? = bindings[rowID], recs.contains(where: { $0.id == id }) { recordID = id }
        if recordID == nil {
            guard let input = input ?? scanVM?.lanScanInput(), var observation = input.observations.first(where: { $0.rowID == rowID }),
                  let network = input.network else { return .failure(.nothingToSaveAgainst) }
            // The user chose this device, so it is saved even if this scan has not settled it.
            observation.settled = true
            observation.answered = true
            // A MAC two rows share proves nothing, so it must not bind this edit to another device's record.
            let dropped = LANMatcher.droppedMACs(for: observation, among: input.observations, network: network)
            observation.macs = observation.macs.filter { LANMatcher.normalizeMAC($0).map { !dropped.contains($0) } ?? true }
            let result = LANMatcher.reconcile([observation], records: recs, network: network, live: input.observations)
            switch result.bindings[rowID] {
            case .record(let id)?: recordID = id
            case .ambiguous?: return .failure(.disabled("More than one saved device matches this one, so it cannot be edited."))
            case .held?: return .failure(.disabled("This address belongs to a saved device that is known by name or MAC address, so it cannot be edited here."))
            default: return .failure(.nothingToSaveAgainst)
            }
            recs = result.records
            absorbed = result.absorbed
            createdFrom = observation
        }
        guard let id = recordID, let index = recs.firstIndex(where: { $0.id == id }) else { return .failure(.nothingToSaveAgainst) }
        change(&recs[index])
        do { try store.replace(with: recs) } catch {
            logger.error("Saved devices write failed: \(error.localizedDescription, privacy: .public)")
            return .failure(.disabled("The change could not be saved."))
        }
        follow(absorbed)
        records = store.records
        suppressedRows.remove(rowID)
        bindings[rowID] = .record(id)
        if let createdFrom { matchedBy[rowID] = Self.matchKinds([createdFrom], bindings: [rowID: .record(id)], records: records)[rowID] }
        return .success(())
    }

    private static func apply(_ edit: LANEdit, entered: String?, to record: inout LANRecord) {
        let name = edit.name.trimmingCharacters(in: .whitespacesAndNewlines)
        record.userName = name.isEmpty ? nil : name
        record.icon = edit.icon
        record.notes = edit.notes.trimmingCharacters(in: .whitespacesAndNewlines)
        record.enteredMAC = entered
        record.typeOverride = edit.typeOverride
        record.known = edit.known
    }

    /// Saves the user's fields on a record that has no live row (the offline Saved detail).
    @discardableResult
    func save(_ edit: LANEdit, forRecord id: UUID) -> Result<Void, LANEditError> {
        if case .disabled(let reason) = editAvailability(forRow: UUID()) { return .failure(.disabled(reason)) }
        var entered: String?
        let typed = edit.enteredMAC.trimmingCharacters(in: .whitespacesAndNewlines)
        if !typed.isEmpty {
            guard let normalized = LANMatcher.normalizeMAC(typed) else { return .failure(LANEditError.forMAC(typed)) }
            entered = normalized
        }
        var recs = store.records
        guard let index = recs.firstIndex(where: { $0.id == id }) else { return .failure(.nothingToSaveAgainst) }
        Self.apply(edit, entered: entered, to: &recs[index])
        do { try store.replace(with: recs) } catch {
            logger.error("Saved devices write failed: \(error.localizedDescription, privacy: .public)")
            return .failure(.disabled("The change could not be saved."))
        }
        records = store.records
        return .success(())
    }

    /// Saved records with no live row, empty while scanning or before a pass has decided the live rows.
    /// Shows records from every network; never the phone's own.
    func offlineRecords(liveRowIDs: [UUID], isScanning: Bool) -> [LANRecord] {
        guard hasDecidedBindings, !isScanning, liveRowIDs.allSatisfy({ bindings[$0] != nil }) else { return [] }
        // Without a network nothing binds, so a live row would be listed twice.
        if currentNetwork == nil, !liveRowIDs.isEmpty { return [] }
        var bound = Set<UUID>()
        for rowID in liveRowIDs {
            switch bindings[rowID] {
            case .record(let id)?: bound.insert(id)
            default: break
            }
        }
        return records.filter { record in
            !bound.contains(record.id) && record.ownPhone != true
        }
    }

    /// The records never seen on the network with this address range, empty while the range is unknown.
    func otherNetworkIDs(among records: [LANRecord], cidr: String) -> Set<UUID> {
        guard let current = network(forCIDR: cidr) else { return [] }
        // One comparison per distinct network, since the list asks on every render.
        var isCurrent: [LANNetwork: Bool] = [:]
        for network in Set(records.flatMap { $0.identifiers.map(\.network) }) { isCurrent[network] = LANMatcher.compatible(network, current) }
        return Set(records.filter { record in
            !record.identifiers.isEmpty && !record.identifiers.contains { isCurrent[$0.network] == true }
        }.map(\.id))
    }

    /// Records a live row could be without being matched to them, so their Saved rows can say so instead of "not seen now".
    func possiblyLiveRecordIDs(liveRowIDs: [UUID]) -> Set<UUID> {
        var ids = Set(liveRowIDs.flatMap { ambiguousCandidates[$0] ?? [] })
        for row in liveRowIDs { if case .held(let id)? = bindings[row] { ids.insert(id) } }
        // A device that moved here from another network without a readable MAC gets a new record; its host name ties it to the old one.
        let live = liveRowIDs.compactMap { record(forRow: $0) }
        let liveIDs = Set(live.map(\.id))
        var liveByHost: [String: [LANRecord]] = [:]
        for record in live { for host in LANMatcher.distinctHosts(record) { liveByHost[host, default: []].append(record) } }
        guard !liveByHost.isEmpty else { return ids }
        for record in records where !liveIDs.contains(record.id) {
            let sameName = LANMatcher.distinctHosts(record).flatMap { liveByHost[$0] ?? [] }
            if sameName.contains(where: { LANMatcher.mayBeSame($0, record) }) { ids.insert(record.id) }
        }
        return ids
    }

    /// Removes one record. Its rows fall back to the scan's own names and it is not saved again until the next scan starts.
    @discardableResult
    func forget(recordID: UUID) -> Bool {
        guard store.isWritable else { return false }
        do { try store.remove(id: recordID) } catch { return false }
        updateHistory { try $0.remove(recordID: recordID) }
        suppressedRows.formUnion(bindings.filter { $0.value == .record(recordID) || $0.value == .held(recordID) }.keys)
        let provisionalRows = provisional.filter { $0.value == recordID }.keys
        suppressedRows.formUnion(provisionalRows)
        records = store.records
        dropMissingPins(emptiedByUser: true)
        bindings = bindings.mapValues { binding in
            switch binding {
            case .record(let id), .held(let id): return id == recordID ? .unmatched : binding
            default: return binding
            }
        }.merging(provisionalRows.map { ($0, LANBinding.unmatched) }, uniquingKeysWith: { _, new in new })
        provisional = provisional.filter { $0.value != recordID }
        matchedBy = matchedBy.filter { bindings[$0.key] != .unmatched }
        suggestions = suggestions.filter { $0.a != recordID && $0.b != recordID }
        ambiguousCandidates = ambiguousCandidates.mapValues { $0.filter { $0 != recordID } }.filter { !$0.value.isEmpty }
        return true
    }

    /// Forgets a live row's record, if it has one, and takes the row off the list. False when the record could not be removed.
    @discardableResult
    func deleteDevice(rowID: UUID) -> Bool {
        if let id = recordID(forRow: rowID), !forget(recordID: id) { return false }
        suppressedRows.insert(rowID)
        scanVM?.deleteRow(rowID)
        return true
    }

    /// Removes the saved file, the change history and their aside copies. The widget snapshot keeps its counts and drops its new devices.
    @discardableResult
    func deleteAll() -> DeleteAllResult {
        do { try store.deleteAll() } catch {
            logger.error("Delete all failed: \(error.localizedDescription, privacy: .public)")
            return .nothingDeleted
        }
        var result = DeleteAllResult.done
        do {
            try history.deleteAll()
            historyEntries = []
            historyLoaded = true
        } catch {
            logger.error("Change history delete failed: \(error.localizedDescription, privacy: .public)")
            result = .historyKept
        }
        suppressedRows.formUnion(bindings.keys)
        suppressedRows.formUnion((scanVM?.devices ?? []).map(\.id))
        records = []
        dropMissingPins(emptiedByUser: true)
        bindings = bindings.mapValues { _ in .unmatched }
            .merging(provisional.keys.map { ($0, LANBinding.unmatched) }, uniquingKeysWith: { _, new in new })
        provisional = [:]
        provisionalTask?.cancel()
        provisionalTask = nil
        matchedBy = [:]
        suggestions = []
        ambiguousCandidates = [:]
        return result
    }

    /// A new scan may save again, including a device that was forgotten.
    func noteScanStarted() {
        suppressedRows.removeAll()
        clearProvisional(showNothing: false)
        // Rows already on screen when the start edge arrives are matched again instead of waiting for new evidence.
        scheduleProvisionalRefresh()
    }

    /// Matches undecided rows against the saved records while a scan runs, so saved names show before it ends. Writes nothing.
    func refreshProvisional() {
        guard let vm = scanVM, vm.isScanning || vm.scanner.isScanning,
              let input = vm.lanScanInput(), let network = input.network, !network.subnet.isEmpty else { return }
        let live = input.observations.filter { bindings[$0.rowID] == nil && !suppressedRows.contains($0.rowID) }
        var next: [UUID: UUID] = [:]
        for o in live {
            let dropped = LANMatcher.droppedMACs(for: o, among: input.observations, network: network)
            if case .match(let id) = LANMatcher.resolve(o, in: records, network: network, droppedMACs: dropped, live: input.observations) { next[o.rowID] = id }
        }
        for row in provisional.keys where next[row] == nil && bindings[row] == nil {
            matchedBy[row] = nil
            droppedProvisional.insert(row)
        }
        droppedProvisional.subtract(next.keys)
        let kinds = Self.matchKinds(live, bindings: next.mapValues { .record($0) }, records: records)
        for (row, kind) in kinds { matchedBy[row] = kind }
        provisional = next
    }

    /// Coalesces mid-scan evidence into one `refreshProvisional` after a short delay.
    func scheduleProvisionalRefresh() {
        guard provisionalTask == nil else { return }
        let delay = provisionalDelay
        provisionalTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard let self, !Task.isCancelled else { return }
            self.provisionalTask = nil
            self.refreshProvisional()
        }
    }

    /// Wires the scan's end and its late evidence to the inventory. `requiresGrant` is true when the app is not active.
    func connect(to vm: NetworkScanViewModel, requiresGrant: @escaping () -> Bool) {
        scanVM = vm
        vm.savedResolver = { [weak self] id in self?.overlay(forRow: id) ?? .undecided }
        changes.sink { [weak vm] in MainActor.assumeIsolated { vm?.refreshSavedOverlay() } }.store(in: &cancellables)
        vm.$isScanning.removeDuplicates().filter { $0 }
            .sink { [weak self] _ in MainActor.assumeIsolated { self?.noteScanStarted() } }
            .store(in: &cancellables)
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
                    if let vm, vm.isScanning || vm.scanner.isScanning { self?.scheduleProvisionalRefresh() }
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
        if let input { commit(input) } else { clearProvisional() }
    }

    /// Drops the read-only matches and the match kinds they added. With `showNothing` the rows they named show no saved fields;
    /// without it they keep what they show until a pass or a new match decides them.
    private func clearProvisional(showNothing: Bool = true) {
        provisionalTask?.cancel()
        provisionalTask = nil
        let unbound = provisional.keys.filter { bindings[$0] == nil }
        for row in unbound { matchedBy[row] = nil }
        if showNothing { droppedProvisional.formUnion(unbound) } else { droppedProvisional.removeAll() }
        provisional = [:]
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
        clearProvisional()
        currentNetwork = input.network
        hasDecidedBindings = true
        guard store.isWritable, !input.observations.isEmpty else { return }
        let live = input.observations.filter { !suppressedRows.contains($0.rowID) }
        let result = LANMatcher.reconcile(live, records: store.records, network: input.network, live: input.observations)
        if result.records != store.records || store.needsSave {
            let failed = { [logger] (error: any Error) in logger.error("Saved devices write failed: \(error.localizedDescription, privacy: .public)") }
            do { try store.save(result.records) { if let error = $0 { failed(error) } } } catch { return failed(error) }
        }
        follow(result.absorbed)
        records = store.records
        dropMissingPins()
        // A row that is not settled and matched nothing keeps what it was bound to, so it does not lose its name while the scan runs.
        var next = result.bindings
        for o in live where !(o.settled && o.answered) && next[o.rowID] == .unmatched {
            if let previous = bindings[o.rowID] { next[o.rowID] = previous }
        }
        for row in suppressedRows { next[row] = .unmatched }
        bindings = next
        suggestions = result.suggestions
        ambiguousCandidates = result.ambiguousCandidates
        macsHidden = input.macsHidden
        matchedBy = Self.matchKinds(live, bindings: next, records: records)
        recordHistory(input, live: live, ambiguous: result.ambiguousCandidates)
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
