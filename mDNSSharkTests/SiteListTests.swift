import Foundation
import Testing
@testable import mDNSShark

@Suite("The repeat rule reports only a steady rhythm")
struct RepeatDetectorTests {
    /// Starts after the given gaps.
    private func period(_ gaps: [Double]) -> TimeInterval? {
        var date = Date(timeIntervalSince1970: 1_800_000_000)
        let starts = [date] + gaps.map { date += $0; return date }
        return RepeatDetector.period(starts: starts.reversed())
    }

    @Test func elevenSecondBeaconIsFound() throws {
        let found = try #require(period([10.9, 11.4, 10.2, 10.9, 11.8, 10.9, 10.1, 11.0, 10.9, 10.9, 10.5, 11.2, 10.9]))
        #expect(abs(found - 10.9) < 0.01)
        #expect(RepeatDetector.text(period: found) == "about every 11 s")
    }

    @Test func aFewOutliersPass() {
        #expect(period([10, 10, 10, 60, 10, 10, 10, 10]) != nil)
        #expect(period([10, 10, 30, 60, 10, 10, 10, 90]) == nil)
    }

    @Test(arguments: [[], [10], [11, 11, 11], [0.1, 0.1, 0.1, 0.1, 0.1], [2, 2, 2, 1.9], [3, 9, 4, 15, 6]])
    func otherRhythmsAreNot(gaps: [Double]) { #expect(period(gaps) == nil) }

    @Test func minutesFromTwoMinutesOn() {
        #expect(RepeatDetector.text(period: 119) == "about every 119 s")
        #expect(RepeatDetector.text(period: 121) == "about every 2 min")
    }
}

@Suite("A site row says what is known about its name")
struct SiteRowModelTests {
    private let last = Calendar.current.date(from: DateComponents(year: 2026, month: 12, day: 28, hour: 15, minute: 1, second: 9))!

    private func model(_ source: SiteEntry.NameSource, connections: Int = 12, starts: [Date] = []) -> SiteRowModel {
        SiteRowModel(entry: SiteEntry(key: "api.example.com", nameSource: source, addresses: [], ports: [443], connections: connections,
                                      bytesOut: 400_000, bytesIn: 1_000_000, firstSeen: last, lastSeen: last, recentStarts: starts))
    }

    @Test func namesAndSources() {
        #expect(model(.sni).sourceText == "TLS handshake" && model(.sni).symbol == "globe")
        #expect(model(.dns).sourceText == "DNS answer" && model(.dns).symbol == "globe")
        #expect(model(.address(names: [])).symbol == "network" && model(.address(names: [])).candidatesText == nil)
        #expect(model(.address(names: ["b.example", "a.example"])).candidatesText == "2 names use this address: b.example, a.example")
        #expect(model(.address(names: ["a", "b", "c", "d"])).candidatesText == "At least 4 names use this address: a, b, c, d")
    }

    @Test func detailAndSpokenText() {
        let beacon = model(.sni, starts: (0..<6).map { last + Double($0) * 11 })
        #expect(beacon.detailText.hasPrefix("12 connections · 1") && beacon.detailText.hasSuffix(" · last 15:01:09"))
        #expect(beacon.repeatText == "about every 11 s")
        #expect(beacon.accessibilityLabel.hasPrefix("api.example.com, TLS handshake, 12 connections, "))
        #expect(beacon.accessibilityLabel.hasSuffix("last 15:01:09, about every 11 s"))
        #expect(model(.sni, connections: 1).detailText.hasPrefix("1 connection ·") && model(.sni).repeatText == nil)
    }
}

@MainActor
@Suite("SiteStore follows sites.json")
struct SiteStoreTests {
    private func folder() throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("sites-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        return folder
    }

    private func write(_ seconds: Double, schema: Int = 1, sites: [SiteEntry] = [], in folder: URL) throws {
        let date = Date(timeIntervalSince1970: seconds)
        let snapshot = SiteSnapshot(schemaVersion: schema, captureStart: date, writtenAt: date, sites: sites, droppedFlows: 0, sitesTruncated: false)
        try JSONEncoder().encode(snapshot).write(to: SiteSnapshot.fileURL(in: folder))
    }

    @Test func readsNewerListsAndIgnoresUnknownOnes() async throws {
        let folder = try folder(); defer { try? FileManager.default.removeItem(at: folder) }
        let store = SiteStore(container: folder)
        await store.readNew()
        #expect(store.snapshot == nil)
        try Data().write(to: SiteSnapshot.fileURL(in: folder))   // as at the start of a capture
        await store.readNew()
        #expect(store.snapshot == nil)
        for second in [1.0, 2] {
            try write(second, in: folder)
            await store.readNew()
            #expect(store.snapshot?.writtenAt.timeIntervalSince1970 == second)
        }
        try write(3, schema: 2, in: folder)
        await store.readNew()
        #expect(store.snapshot?.writtenAt.timeIntervalSince1970 == 2)
        store.clear()
        #expect(store.snapshot == nil)
    }

    @Test func aRelaunchShowsTheListAndDeleteCaptureRemovesIt() async throws {
        let folder = try folder(); defer { try? FileManager.default.removeItem(at: folder) }
        let entry = SiteEntry(key: "a.example", nameSource: .sni, addresses: [], ports: [443], firstSeen: .now, lastSeen: .now)
        try write(1, sites: [entry], in: folder)
        let manager = PacketCaptureManager(container: folder)
        await manager.restoreLastCapture(tunnel: { .stopped })
        #expect(manager.sites.snapshot != nil && manager.packets.isEmpty && manager.hasCapture)
        manager.deleteCapture()
        #expect(manager.sites.snapshot == nil)
        #expect(!FileManager.default.fileExists(atPath: SiteSnapshot.fileURL(in: folder).path))
    }
}
