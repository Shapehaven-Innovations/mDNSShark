import Testing
import Foundation
import HTTPExchange
@testable import mDNSShark

@Suite("Capture files are recreated empty and kept out of backups")
struct CaptureFileProtectionTests {
    private func tempURL() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("capture-\(UUID().uuidString)")
    }

    /// A fresh URL, because resource values are cached per URL instance.
    private func isExcludedFromBackup(_ url: URL) throws -> Bool? {
        try URL(fileURLWithPath: url.path).resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup
    }

    @Test func createdFileIsEmptyAndExcludedFromBackup() throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        #expect(CaptureFileProtection.create(at: url))
        #expect(try Data(contentsOf: url).isEmpty)
        #expect(try isExcludedFromBackup(url) == true)
    }

    @Test func createReplacesAnExistingFile() throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        try Data(repeating: 1, count: 10).write(to: url)
        #expect(CaptureFileProtection.create(at: url))
        #expect(try Data(contentsOf: url).isEmpty)
        #expect(try isExcludedFromBackup(url) == true)
    }

    @Test func createFailsWithoutAFolder() {
        #expect(!CaptureFileProtection.create(at: tempURL().appendingPathComponent("missing")))
    }

    @Test func writeProtectedRoundTripsAndStaysExcludedAfterARewrite() throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        for text in ["first", "second"] {
            CaptureFileProtection.writeProtected(Data(text.utf8), to: url)
            #expect(try Data(contentsOf: url) == Data(text.utf8))
            #expect(try isExcludedFromBackup(url) == true)
        }
    }

    @Test func pcapIsExcludedFromBackup() throws {
        let url = tempURL(); defer { try? FileManager.default.removeItem(at: url) }
        let writer = PCAPWriter(fileURL: url)
        try writer.startCapture()
        _ = writer.finish()
        #expect(try isExcludedFromBackup(url) == true)
    }

    @Test func provisionalMetaMarksARunningCapture() throws {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let data = try JSONSerialization.data(withJSONObject: CaptureFileProtection.provisionalMeta(start: start, availableMemory: 1_000))
        let meta = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(meta["state"] as? String == "running")
        #expect(meta["captureStart"] as? String == "2027-01-15T08:00:00Z")
        #expect(meta["totalPackets"] as? Int == 0)
    }

    @Test func startMetaCarriesAvailableMemory() {
        let start = Date()
        #expect(CaptureFileProtection.provisionalMeta(start: start, availableMemory: 52_428_800)["availableMemoryAtStart"] as? Int == 52_428_800)
        #expect(CaptureFileProtection.provisionalMeta(start: start, availableMemory: 0)["availableMemoryAtStart"] as? Int == 0)
    }
}

@Suite("exchanges.log expires seven days after its capture started")
struct ExchangesLogExpiryTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let day: TimeInterval = 24 * 3600

    /// A container with an exchanges.log holding one record from `recordAge` days ago, and a capture.pcap.
    private func container(metaAge: Double?, recordAge: Double?) throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("expiry-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        var log = Data()
        if let recordAge {
            log = try ExchangeLineCoding.encode(HTTPExchangeRecord(
                sessionNumber: 1, indexInSession: 0, host: "example.com", destinationIP: "192.0.2.1", destinationPort: 443,
                upstreamVerified: true, startedAt: now.addingTimeInterval(-recordAge * day)))
        }
        try log.write(to: CaptureFileProtection.exchangesLogURL(in: folder))
        try Data([1]).write(to: folder.appendingPathComponent("capture.pcap"))
        if let metaAge {
            let meta = CaptureFileProtection.provisionalMeta(start: now.addingTimeInterval(-metaAge * day), availableMemory: 0)
            try JSONSerialization.data(withJSONObject: meta).write(to: folder.appendingPathComponent("capture-meta.json"))
        }
        return folder
    }

    private func hasLog(_ folder: URL) -> Bool {
        FileManager.default.fileExists(atPath: CaptureFileProtection.exchangesLogURL(in: folder).path)
    }

    @Test func purgeRemovesOnlyAnOldExchangesLog() throws {
        let folder = try container(metaAge: 8, recordAge: 1); defer { try? FileManager.default.removeItem(at: folder) }
        #expect(CaptureFileProtection.purgeExpiredExchanges(in: folder, now: now))
        #expect(!hasLog(folder))
        #expect(FileManager.default.fileExists(atPath: folder.appendingPathComponent("capture.pcap").path))
        #expect(FileManager.default.fileExists(atPath: folder.appendingPathComponent("capture-meta.json").path))
        #expect(!CaptureFileProtection.purgeExpiredExchanges(in: folder, now: now))
    }

    @Test func purgeKeepsARecentExchangesLog() throws {
        let folder = try container(metaAge: 6, recordAge: 20); defer { try? FileManager.default.removeItem(at: folder) }
        #expect(!CaptureFileProtection.purgeExpiredExchanges(in: folder, now: now))
        #expect(hasLog(folder))
    }

    @Test func purgeFallsBackToFirstRecordDateWithoutMeta() throws {
        let old = try container(metaAge: nil, recordAge: 8); defer { try? FileManager.default.removeItem(at: old) }
        #expect(CaptureFileProtection.purgeExpiredExchanges(in: old, now: now))
        #expect(!hasLog(old))
        let recent = try container(metaAge: nil, recordAge: 6); defer { try? FileManager.default.removeItem(at: recent) }
        #expect(!CaptureFileProtection.purgeExpiredExchanges(in: recent, now: now))
        #expect(hasLog(recent))
    }

    @Test func purgeKeepsTheLogWhenNoDateIsKnown() throws {
        let folder = try container(metaAge: nil, recordAge: nil); defer { try? FileManager.default.removeItem(at: folder) }
        #expect(!CaptureFileProtection.purgeExpiredExchanges(in: folder, now: now))
        #expect(hasLog(folder))
    }
}

@Suite("Exchange recording switches", .serialized)
struct ExchangeRecordingSettingsTests {
    @Test func recordingIsOnAndResponseBodiesAreOffByDefault() {
        let keys = ["exchangeRecordingEnabled", "exchangeResponseBodies"]
        let saved = keys.map { SharedSettings.suite.object(forKey: $0) }
        defer { for (key, value) in zip(keys, saved) { SharedSettings.suite.set(value, forKey: key) } }
        keys.forEach { SharedSettings.suite.removeObject(forKey: $0) }
        #expect(SharedSettings.exchangeRecordingEnabled)
        #expect(!SharedSettings.exchangeResponseBodies)
        SharedSettings.exchangeRecordingEnabled = false
        #expect(!SharedSettings.exchangeRecordingEnabled)
    }
}
