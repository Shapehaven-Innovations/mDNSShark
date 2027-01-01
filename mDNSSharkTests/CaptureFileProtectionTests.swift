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

@Test func protocolsWithoutASwitchAreRecordedWhenAllAreOn() {
    let all = SharedSettings.allProtocols
    #expect(SharedSettings.records("IP(50)", filter: all) && SharedSettings.records("TCP", filter: all))
    #expect(!SharedSettings.records("IP(50)", filter: all.subtracting(["ICMP"])))
    #expect(!SharedSettings.records("ICMP", filter: all.subtracting(["ICMP"])))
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
