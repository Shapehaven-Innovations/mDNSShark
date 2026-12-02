// mDNSSharkTests/LANInventoryServiceTests.swift
import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

/// Checks `condition` every 20 ms for up to `timeout` seconds; true as soon as it holds.
@MainActor
fileprivate func waitUntil(timeout: Double = 2, _ condition: () -> Bool) async -> Bool {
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
        LANInventory(store: LANInventoryStore(fileURL: url), debounce: debounce)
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

    private func exists(_ url: URL) -> Bool { FileManager.default.fileExists(atPath: url.path) }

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
}
