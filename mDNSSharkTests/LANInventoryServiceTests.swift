// mDNSSharkTests/LANInventoryServiceTests.swift
import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

/// Checks `condition` every 20 ms for up to `timeout` seconds; true as soon as it holds.
@MainActor
fileprivate func waitUntil(timeout: Double = 10, _ condition: () -> Bool) async -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if condition() { return true }
        try? await Task.sleep(for: .milliseconds(20))
    }
    return condition()
}

@MainActor
@Suite("LANInventory writes only through the coordinator path")
struct LANInventoryServiceTests {
    private func fileURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("lan-svc-\(UUID().uuidString)/devices.json")
    }

    private func inventory(_ url: URL, debounce: Duration = .seconds(60)) -> LANInventory {
        let inv = LANInventory(store: LANInventoryStore(fileURL: url), debounce: debounce, defaults: .isolated())
        inv.history.finishLoading()
        return inv
    }

    /// Waits until the view model has seen the scan start and end. The commit runs in the same sink as the end, so it is done by then.
    private func runScan(_ f: LANFixture) async {
        f.vm.scanner.isScanning = true
        _ = await waitUntil { f.vm.isScanning }
        f.vm.scanner.isScanning = false
        _ = await waitUntil { !f.vm.isScanning }
    }

    private func tvRows(_ f: LANFixture) {
        let rows = [LANFixture.bonjour("192.168.1.30", host: "tv.local.")]
        f.vm.scanner.devices = rows   // what the scan-end re-apply reads
        f.vm.apply(raw: rows)
        f.settle("192.168.1.30")
    }

    private func exists(_ url: URL) -> Bool {
        LANInventoryStore.finishWrites()
        return FileManager.default.fileExists(atPath: url.path)
    }

    /// A first launch that saves "Living Room TV" for tv.local, then a fresh inventory and view model as after a relaunch.
    private func relaunchWithSavedTV(requiresGrant: Bool = false) async throws -> (url: URL, inv: LANInventory, f: LANFixture) {
        let url = fileURL()
        let first = inventory(url)
        let f1 = LANFixture()
        first.connect(to: f1.vm, requiresGrant: { false })
        tvRows(f1)
        await runScan(f1)
        #expect(await waitUntil { !first.records.isEmpty })
        let row = try #require(f1.vm.devices.first { $0.ipAddress == "192.168.1.30" })
        guard case .success = first.save(LANEdit(name: "Living Room TV"), forRow: row.id) else {
            Issue.record("save failed")
            throw CancellationError()
        }
        let inv = inventory(url)
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { requiresGrant })
        return (url, inv, f)
    }

    @Test func aSavedNameShowsWhileTheScanIsStillRunning() async throws {
        let (url, inv, f) = try await relaunchWithSavedTV()
        let written = try Data(contentsOf: url)
        f.vm.scanner.isScanning = true
        _ = await waitUntil { f.vm.isScanning }
        tvRows(f)
        #expect(await waitUntil { f.vm.devices.first { $0.ipAddress == "192.168.1.30" }?.saved?.name == "Living Room TV" })
        #expect(f.vm.isScanning)
        #expect(inv.bindings.isEmpty)
        #expect(try Data(contentsOf: url) == written)
        let row = try #require(f.vm.devices.first { $0.ipAddress == "192.168.1.30" })
        #expect(inv.matchedBy[row.id] == .host)
    }

    @Test func provisionalMatchesGiveWayToTheScanEndCommit() async throws {
        let (_, inv, f) = try await relaunchWithSavedTV()
        f.vm.scanner.isScanning = true
        _ = await waitUntil { f.vm.isScanning }
        tvRows(f)
        #expect(await waitUntil { !inv.provisional.isEmpty })
        f.vm.scanner.isScanning = false
        _ = await waitUntil { !f.vm.isScanning }
        #expect(await waitUntil { !inv.bindings.isEmpty })
        #expect(inv.provisional.isEmpty)
        #expect(f.vm.devices.first { $0.ipAddress == "192.168.1.30" }?.saved?.name == "Living Room TV")
    }

    @Test func aScanThatSavesNothingAlsoDropsTheNamesItShowed() async throws {
        let (_, inv, f) = try await relaunchWithSavedTV(requiresGrant: true)
        f.vm.scanner.isScanning = true
        _ = await waitUntil { f.vm.isScanning }
        tvRows(f)
        #expect(await waitUntil { f.vm.devices.first { $0.ipAddress == "192.168.1.30" }?.saved?.name == "Living Room TV" })
        f.vm.scanner.isScanning = false
        _ = await waitUntil { !f.vm.isScanning }
        #expect(await waitUntil { f.vm.devices.first { $0.ipAddress == "192.168.1.30" }?.saved == nil })
        #expect(inv.provisional.isEmpty)
        let row = try #require(f.vm.devices.first { $0.ipAddress == "192.168.1.30" })
        #expect(inv.overlay(forRow: row.id) == .none)
    }

    @Test func aRowMatchingNoSavedDeviceStaysUndecidedMidScan() async throws {
        let (_, inv, f) = try await relaunchWithSavedTV()
        f.vm.scanner.isScanning = true
        _ = await waitUntil { f.vm.isScanning }
        let rows = [LANFixture.bonjour("192.168.1.31", host: "printer.local.")]
        f.vm.scanner.devices = rows
        f.vm.apply(raw: rows)
        f.settle("192.168.1.31")
        try? await Task.sleep(for: .milliseconds(600))
        let row = try #require(f.vm.devices.first { $0.ipAddress == "192.168.1.31" })
        #expect(inv.overlay(forRow: row.id) == .undecided)
        #expect(row.saved == nil)
    }

    @Test func nothingIsWrittenUntilTheScanFinishes() async {
        let url = fileURL()
        let inv = inventory(url)
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        tvRows(f)
        #expect(!exists(url))
        #expect(inv.records.isEmpty)
        await runScan(f)
        #expect(await waitUntil { exists(url) })
        #expect(inv.records.count == 1)
        #expect(inv.records.first?.firstSeen == f.start)
    }

    @Test func bindingsArePublishedByRowID() async throws {
        let inv = inventory(fileURL())
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        tvRows(f)
        await runScan(f)
        #expect(await waitUntil { !inv.records.isEmpty })
        let row = try #require(f.vm.devices.first { $0.ipAddress == "192.168.1.30" })
        let record = try #require(inv.records.first)
        #expect(inv.bindings[row.id] == .record(record.id))
        #expect(inv.record(forRow: row.id) == record)
        #expect(inv.matchedBy[row.id] == .host)
        #expect(inv.record(forRow: UUID()) == nil)
    }

    @Test func aSecondScanKeepsFirstSeenAndAdvancesLastSeen() async {
        let inv = inventory(fileURL())
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        tvRows(f)
        await runScan(f)
        #expect(await waitUntil { inv.records.count == 1 })
        let later = f.start.addingTimeInterval(600)
        f.vm.resetForNewScan()
        f.vm.seedScanStart(later)
        tvRows(f)
        await runScan(f)
        #expect(await waitUntil { inv.records.first?.lastSeen == later })
        #expect(inv.records.count == 1)
        #expect(inv.records.first?.firstSeen == f.start)
    }

    @Test func deniedScanRecordsNothing() async {
        let url = fileURL()
        let inv = inventory(url)
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        f.vm.apply(permissionDecision: .denied)
        tvRows(f)
        await runScan(f)
        #expect(inv.records.isEmpty)
        #expect(!exists(url))
    }

    @Test func aScanEndingInTheBackgroundNeedsAConfirmedGrant() async {
        let inv = inventory(fileURL())
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { true })
        tvRows(f)
        await runScan(f)
        #expect(inv.records.isEmpty)   // the scan's own permission check never confirmed a grant
    }

    @Test func restartedScanWritesNothing() async {
        let url = fileURL()
        let inv = inventory(url)
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        tvRows(f)
        f.vm.scanner.isScanning = true
        f.vm.scanner.isScanning = false
        f.vm.scanner.isScanning = true   // a restart: the scanner never goes idle
        _ = await waitUntil { f.vm.isScanning }
        #expect(!(await waitUntil(timeout: 0.3) { !inv.records.isEmpty }))
        #expect(!exists(url))
        f.vm.scanner.isScanning = false
        #expect(await waitUntil { inv.records.count == 1 })
    }

    @Test func lateEvidenceIsSavedAfterTheDebounceWhileIdle() async {
        let inv = inventory(fileURL(), debounce: .milliseconds(80))
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        tvRows(f)
        await runScan(f)
        #expect(await waitUntil { inv.records.count == 1 })
        #expect(inv.records.first?.identifiers.contains { $0.kind == .mac } == false)
        f.settle("192.168.1.30", [DeviceEnrichment(mac: "a4:77:33:00:00:01", manufacturer: nil, inferredOS: nil, openPorts: [], source: .ouiLookup)])
        #expect(await waitUntil { inv.records.first?.identifiers.contains { $0.kind == .mac && $0.value == "a4:77:33:00:00:01" } == true })
        #expect(inv.records.count == 1)
        #expect(inv.records.first?.lastSeen == f.start)
    }

    @Test func lateEvidenceIsNotSavedMidScan() async {
        let url = fileURL()
        let inv = inventory(url, debounce: .milliseconds(20))
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        f.vm.scanner.isScanning = true
        tvRows(f)
        #expect(!(await waitUntil(timeout: 0.3) { !inv.records.isEmpty }))
        #expect(!exists(url))
        f.vm.scanner.isScanning = false
    }

    @Test func anUnwritableStoreWritesNothing() async throws {
        let url = fileURL()
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        let newer = Data(#"{"schema": 99, "devices": []}"#.utf8)
        try newer.write(to: url)
        let inv = inventory(url)
        #expect(!inv.isWritable)
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        tvRows(f)
        await runScan(f)
        #expect(try Data(contentsOf: url) == newer)
        #expect(inv.records.isEmpty)
        #expect(inv.bindings.isEmpty)
    }

    @Test func noNetworkWritesNothing() async {
        let url = fileURL()
        let inv = inventory(url)
        // A phone with no primary subnet: the row has no network to be saved under.
        let vm = NetworkScanViewModel(ownAddresses: { ["192.168.1.20"] }, probe: { _, _ in })
        vm.seedScanStart(Date(timeIntervalSince1970: 1_800_000_000))
        inv.connect(to: vm, requiresGrant: { false })
        vm.apply(raw: [LANFixture.bonjour("192.168.1.30", host: "tv.local.")])
        vm.ingestEnrichment(ip: "192.168.1.30", enrichments: [])
        vm.scanner.isScanning = true
        _ = await waitUntil { vm.isScanning }
        vm.scanner.isScanning = false
        _ = await waitUntil { !vm.isScanning }
        #expect(inv.records.isEmpty)
        #expect(!exists(url))
    }

    // MARK: change history

    /// Two devices and a router whose MAC the ARP table shows, so presence can be told.
    private func anchoredFixture() -> LANFixture { LANFixture(lookup: { $0 == "192.168.1.1" ? .resolved("3c:aa:00:00:00:01") : .missing }) }

    private func scanRows(_ f: LANFixture, _ hosts: [Int], unsettled: [Int] = []) {
        let rows = (hosts + unsettled).map { LANFixture.bonjour("192.168.1.\($0)", host: "host\($0).local.") }
        f.vm.scanner.devices = rows
        f.vm.apply(raw: rows)
        for host in hosts { f.settle("192.168.1.\(host)", refused: []) }
    }

    private func nextScan(_ f: LANFixture, after seconds: TimeInterval) {
        f.vm.resetForNewScan()
        f.vm.seedScanStart(f.start.addingTimeInterval(seconds))
    }

    private func kinds(_ inv: LANInventory) -> [LANChangeKind] { inv.latestEntry?.events.map(\.kind) ?? [] }

    @Test func aMissingDeviceIsRecordedOnceThenReturns() async {
        let url = fileURL()
        let inv = inventory(url)
        let f = anchoredFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        scanRows(f, [30, 31, 32])
        await runScan(f)
        #expect(inv.historyEntries.count == 1)
        #expect(kinds(inv).isEmpty)

        nextScan(f, after: 60)
        scanRows(f, [30, 31])
        await runScan(f)
        #expect(kinds(inv) == [.notSeen])
        #expect(inv.latestEntry?.events.first?.name == "host32.local.")
        #expect(inv.latestEntry?.events.first?.lastSeen == f.start)

        nextScan(f, after: 120)
        scanRows(f, [30, 31])
        await runScan(f)
        #expect(kinds(inv).isEmpty)

        nextScan(f, after: 180)
        scanRows(f, [30, 31, 32, 33])
        await runScan(f)
        #expect(kinds(inv) == [.firstSeen, .returned])
        inv.history.flush()
        #expect(inventory(url).historyEntries.map { $0.events.map(\.kind) } == [[], [.notSeen], [], [.firstSeen, .returned]])
    }

    @Test func aRowStillOnScreenIsNotCalledMissing() async {
        let inv = inventory(fileURL())
        let f = anchoredFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        scanRows(f, [30, 31, 32])
        await runScan(f)
        nextScan(f, after: 60)
        scanRows(f, [30, 31], unsettled: [32])
        await runScan(f)
        #expect(inv.historyEntries.count == 2)
        #expect(kinds(inv).isEmpty)
    }

    @Test func aLateAnswerAmendsTheSameEntry() async {
        let inv = inventory(fileURL(), debounce: .milliseconds(20))
        let f = anchoredFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        scanRows(f, [30, 31], unsettled: [32])
        await runScan(f)
        #expect(inv.historyEntries.last?.bound.count == 2)
        f.settle("192.168.1.32", refused: [])
        #expect(await waitUntil { inv.historyEntries.last?.bound.count == 3 })
        #expect(inv.historyEntries.count == 1)
    }

    @Test func withoutARouterIDNothingIsCalledMissing() async {
        let inv = inventory(fileURL())
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        scanRows(f, [30, 31, 32])
        await runScan(f)
        nextScan(f, after: 60)
        scanRows(f, [30, 31])
        await runScan(f)
        #expect(inv.historyEntries.count == 2)
        #expect(kinds(inv).isEmpty)
        #expect(inv.latestEntry?.hasAnchor == false)
    }

    @Test func aDeniedScanRecordsNothing() async {
        let url = fileURL()
        let inv = inventory(url)
        let f = anchoredFixture()
        inv.connect(to: f.vm, requiresGrant: { true })
        scanRows(f, [30, 31])
        await runScan(f)
        #expect(inv.historyEntries.isEmpty)
        #expect(!exists(url.deletingLastPathComponent().appendingPathComponent("changes.json")))
    }

    @Test func forgettingAndDeletingClearTheHistory() async throws {
        let url = fileURL()
        let changes = url.deletingLastPathComponent().appendingPathComponent("changes.json")
        let inv = inventory(url)
        let f = anchoredFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        scanRows(f, [30, 31])
        await runScan(f)
        let gone = try #require(inv.records.first?.id)
        #expect(inv.forget(recordID: gone))
        #expect(inv.historyEntries.last?.bound.count == 1)
        inv.history.flush()
        #expect(try !String(contentsOf: changes, encoding: .utf8).contains(gone.uuidString))
        #expect(inv.deleteAll() == .done)
        #expect(!exists(changes))
        #expect(inv.historyEntries.isEmpty)
    }

    /// The two files in their own folders, so one can be made impossible to delete; `restore` lifts that again.
    private func splitInventory(locked: KeyPath<(devices: URL, changes: URL), URL>) throws -> (inv: LANInventory, files: (devices: URL, changes: URL), restore: () -> Void) {
        let files = (devices: fileURL(), changes: fileURL().deletingLastPathComponent().appendingPathComponent("changes.json"))
        let fm = FileManager.default
        for url in [files.devices, files.changes] {
            try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        }
        let now = Date()
        try LANInventoryStore(fileURL: files.devices).replace(with: [LANRecord(userName: "TV", firstSeen: now, lastSeen: now)])
        let history = LANChangeStore(fileURL: files.changes)
        try history.upsert(LANScanEntry(startedAt: now, updatedAt: now, network: LANNetwork(subnet: "192.168.1.0/24"),
                                        bound: [], seen: [], snapshots: [:], events: []), keeping: [])
        history.flush()
        let inv = LANInventory(store: LANInventoryStore(fileURL: files.devices), history: LANChangeStore(fileURL: files.changes), debounce: .seconds(60), defaults: .isolated())
        inv.history.finishLoading()
        let folder = files[keyPath: locked].deletingLastPathComponent().path
        try fm.setAttributes([.posixPermissions: 0o555], ofItemAtPath: folder)
        return (inv, files, { try? fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: folder) })
    }

    @Test func aFailedDeleteOfTheDevicesLeavesTheHistoryToo() throws {
        let (inv, files, restore) = try splitInventory(locked: \.devices)
        defer { restore() }
        #expect(inv.deleteAll() == .nothingDeleted)
        #expect(inv.records.count == 1)
        #expect(inv.historyEntries.count == 1)
        #expect(exists(files.changes))
    }

    @Test func aFailedDeleteOfTheHistoryIsReportedAsThat() throws {
        let (inv, files, restore) = try splitInventory(locked: \.changes)
        defer { restore() }
        #expect(inv.deleteAll() == .historyKept)
        #expect(inv.records.isEmpty)
        #expect(!exists(files.devices))
        #expect(inv.historyEntries.count == 1)
    }

    @Test func theSavedDevicesFileKeepsItsFormat() async throws {
        let url = fileURL()
        let inv = inventory(url)
        let f = anchoredFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        f.vm.noteWiFi(WiFiNetwork(ssid: "ExampleNet", bssid: "02:00:00:00:00:01"))
        scanRows(f, [30, 31])
        await runScan(f)
        #expect(inv.historyEntries.last?.wifi?.ssid == "ExampleNet")
        LANInventoryStore.finishWrites()
        let text = try String(contentsOf: url, encoding: .utf8)
        #expect(text.contains("\"schema\" : 1"))
        #expect(!text.contains("ExampleNet"))
        #expect(!text.contains("probed"))
    }

    @Test func aChangedCertificateIsReportedForItsRow() async throws {
        let inv = inventory(fileURL())
        let f = anchoredFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        for (index, hash) in ["aa", "bb"].enumerated() {
            if index > 0 { nextScan(f, after: 60) }
            scanRows(f, [30])
            let certificate = TLSCertificateSummary(sha256: hash, isSelfSigned: true)
            f.settle("192.168.1.30", [DeviceEnrichment(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [443], source: .portBanner,
                                                       certificatesByPort: [443: certificate])], refused: [])
            await runScan(f)
        }
        let row = try #require(f.vm.devices.first)
        #expect(inv.certificateChangesByRow == [row.id: [CertificateChange(port: 443, identityChanged: nil)]])
        let record = try #require(inv.record(forRow: row.id))
        #expect(inv.lastChange(forRecord: record.id)?.event.previousSHA256 == "aa")
    }

    @Test func aShortScanCallsNothingMissingAndIsNoBaseline() async {
        let inv = inventory(fileURL())
        let f = anchoredFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        scanRows(f, [30, 31, 32])
        await runScan(f)
        nextScan(f, after: 60)
        f.vm.noteDuration(10)
        scanRows(f, [30, 31])
        await runScan(f)
        #expect(inv.historyEntries.last?.isShort == true)
        #expect(kinds(inv).isEmpty)
        nextScan(f, after: 120)
        f.vm.noteDuration(25)
        scanRows(f, [30, 31, 32])
        await runScan(f)
        #expect(kinds(inv).isEmpty)
    }

    @Test func aHistoryFileFromANewerVersionIsReported() throws {
        let url = fileURL()
        let changes = url.deletingLastPathComponent().appendingPathComponent("changes.json")
        #expect(inventory(url).historyNotice == nil)
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(#"{"schema":99}"#.utf8).write(to: changes)
        let inv = inventory(url)
        #expect(inv.historyNotice?.contains("newer version") == true)
        #expect(inv.deleteAll() == .done)
        #expect(inv.historyNotice == nil)
    }

    // MARK: changes before the history has loaded

    /// A stored history of one scan, and an inventory whose load of it is still held up when this returns.
    private func slowlyLoading() async -> (inv: LANInventory, fixture: LANFixture, changes: URL) {
        let url = fileURL()
        let changes = url.deletingLastPathComponent().appendingPathComponent("changes.json")
        let f = anchoredFixture()
        let first = inventory(url)
        first.connect(to: f.vm, requiresGrant: { false })
        scanRows(f, [30, 31, 32])
        await runScan(f)
        first.history.flush()

        let history = LANChangeStore(fileURL: changes)
        history.writer.async { Thread.sleep(forTimeInterval: 0.3) }
        let inv = LANInventory(store: LANInventoryStore(fileURL: url), history: history, debounce: .seconds(60), defaults: .isolated())
        #expect(!inv.historyLoaded)
        #expect(inv.historyEntries.isEmpty)
        return (inv, f, changes)
    }

    private func stored(_ changes: URL) -> LANChangeStore {
        let store = LANChangeStore(fileURL: changes)
        store.load()
        return store
    }

    @Test func aScanThatEndsBeforeTheHistoryLoadedIsAddedToIt() async {
        let (inv, _, changes) = await slowlyLoading()
        let f = anchoredFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        nextScan(f, after: 60)
        scanRows(f, [30, 31])
        inv.scanDidFinish(f.vm.lanScanInput())
        #expect(inv.historyLoaded)
        #expect(inv.historyEntries.map { $0.events.map(\.kind) } == [[], [.notSeen]])
        inv.history.flush()
        // Dates on disk are rounded to milliseconds, so the rest is compared.
        #expect(stored(changes).entries.map(\.bound) == inv.historyEntries.map(\.bound))
        #expect(stored(changes).entries.map { $0.events.map(\.id) } == inv.historyEntries.map { $0.events.map(\.id) })
    }

    @Test func historyDeletedBeforeItLoadedStaysDeleted() async throws {
        let (inv, _, changes) = await slowlyLoading()
        #expect(inv.deleteAll() == .done)
        #expect(inv.historyLoaded)
        // Past the point where the held-up load would have delivered.
        try await Task.sleep(for: .milliseconds(500))
        #expect(inv.historyEntries.isEmpty)
        #expect(inv.history.entries.isEmpty)
        #expect(!exists(changes))
    }

    @Test func aDeviceForgottenBeforeTheHistoryLoadedIsRemovedFromIt() async throws {
        let (inv, _, changes) = await slowlyLoading()
        let gone = try #require(inv.records.first?.id)
        #expect(inv.forget(recordID: gone))
        inv.history.flush()
        #expect(stored(changes).entries.map(\.bound.count) == [2])
        #expect(inv.historyEntries.map(\.bound.count) == [2])
    }

    @Test func aSettingsVisitSeesLoadingThenTheHistory() async {
        let (inv, _, _) = await slowlyLoading()
        #expect(inv.historyNotice == nil)
        #expect(await waitUntil { inv.historyLoaded })
        #expect(inv.historyEntries.count == 1)
    }
}
