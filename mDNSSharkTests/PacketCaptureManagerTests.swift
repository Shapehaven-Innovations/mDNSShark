import Testing
import Foundation
@testable import mDNSShark

@MainActor
@Suite("exchanges.log is deleted and expired with the capture, never under a running tunnel")
struct PacketCaptureManagerTests {
    private let names = ["packets.log", "capture.pcap", "capture-meta.json", "exchanges.log"]

    /// A container with all four capture files, from a capture that started `days` ago.
    private func container(days: Double) throws -> URL {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("manager-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        for name in names { try Data("{}\n".utf8).write(to: folder.appendingPathComponent(name)) }
        let meta = CaptureFileProtection.provisionalMeta(start: Date().addingTimeInterval(-days * 24 * 3600), availableMemory: 0)
        try JSONSerialization.data(withJSONObject: meta).write(to: folder.appendingPathComponent("capture-meta.json"))
        return folder
    }

    private func files(in folder: URL) throws -> Set<String> {
        Set(try FileManager.default.contentsOfDirectory(atPath: folder.path))
    }

    @Test func deleteCaptureRemovesExchangesToo() throws {
        let folder = try container(days: 0); defer { try? FileManager.default.removeItem(at: folder) }
        PacketCaptureManager(container: folder).deleteCapture()
        #expect(try files(in: folder).isEmpty)
    }

    /// Two packets as the extension writes them, plus an unfinished line.
    private func writePackets(in folder: URL) throws {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        var log = Data()
        for number in 1...2 {
            log += try encoder.encode(PacketModel(frameNumber: number, sourceIP: "10.0.0.2", destinationIP: "192.0.2.1",
                                                  protocolName: "TCP", length: 40, info: "", hexDump: "45")) + Data("\n".utf8)
        }
        try (log + Data("{\"id\":".utf8)).write(to: folder.appendingPathComponent("packets.log"))
    }

    @Test func relaunchRestoresTheLastCapture() async throws {
        let folder = try container(days: 0); defer { try? FileManager.default.removeItem(at: folder) }
        try writePackets(in: folder)
        let manager = PacketCaptureManager(container: folder)
        await manager.restoreLastCapture(tunnel: { .stopped })
        #expect(manager.packets.map(\.frameNumber) == [1, 2])
        #expect(manager.hasCapture && !manager.isCapturing && manager.isTunnelDisconnected)
        #expect(manager.exportURLs() != nil)
        manager.deleteCapture()
        #expect(!manager.hasCapture && manager.packets.isEmpty)
        #expect(try files(in: folder).isEmpty)
    }

    @Test func restoringIsShownOnlyWhileASavedCaptureLoads() async throws {
        let folder = try container(days: 0); defer { try? FileManager.default.removeItem(at: folder) }
        try writePackets(in: folder)
        let manager = PacketCaptureManager(container: folder)
        #expect(!manager.isRestoring)
        await manager.restoreLastCapture(tunnel: { @MainActor in
            #expect(manager.isRestoring)
            return .stopped
        })
        #expect(!manager.isRestoring && manager.packets.count == 2)
        manager.deleteCapture()
        await manager.restoreLastCapture(tunnel: { @MainActor in
            #expect(!manager.isRestoring)
            return .stopped
        })
    }

    @Test func relaunchWithoutFilesShowsNoCapture() async {
        let manager = PacketCaptureManager(container: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString))
        await manager.restoreLastCapture(tunnel: { .stopped })
        #expect(!manager.hasCapture)
    }

    @Test func relaunchJoinsARunningTunnel() async throws {
        let folder = try container(days: 0); defer { try? FileManager.default.removeItem(at: folder) }
        try writePackets(in: folder)
        let manager = PacketCaptureManager(container: folder)
        await manager.restoreLastCapture(tunnel: { .running })
        #expect(manager.isCapturing && !manager.isTunnelDisconnected)
        #expect(manager.packets.count == 2)
        manager.stopCapture()
        #expect(!manager.isCapturing && manager.hasCapture)
    }

    @Test func captureStartedDuringTheRestoreWins() async throws {
        let folder = try container(days: 0); defer { try? FileManager.default.removeItem(at: folder) }
        try writePackets(in: folder)
        let manager = PacketCaptureManager(container: folder)
        await manager.restoreLastCapture(tunnel: { @MainActor in
            manager.isCapturing = true
            return .stopped
        })
        #expect(manager.packets.isEmpty && manager.isCapturing)
    }

    @Test(arguments: [1, 3, 7, 1000])
    func linesSplitAcrossReadsStayWhole(chunk: Int) throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("lines-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: url) }
        try Data("one\ntwo two\n\nfour\nunfinished".utf8).write(to: url)
        var lines: [Data] = [], places: [UInt64] = []
        let end = LineFile.read(url, from: 4, chunk: chunk) { lines.append($0); places.append($1) }
        #expect(lines == ["two two\n", "\n", "four\n"].map { Data($0.utf8) })
        #expect(places == [4, 12, 13])
        #expect(end == 18)
    }

    @Test func purgeSkippedWhileTunnelConnected() async throws {
        let folder = try container(days: 8); defer { try? FileManager.default.removeItem(at: folder) }
        let manager = PacketCaptureManager(container: folder)
        await manager.purgeExpiredExchangesIfIdle(tunnelActive: { true })
        #expect(try files(in: folder) == Set(names))
    }

    @Test func purgeSkippedWhenACaptureStartsMeanwhile() async throws {
        let folder = try container(days: 8); defer { try? FileManager.default.removeItem(at: folder) }
        let manager = PacketCaptureManager(container: folder)
        await manager.purgeExpiredExchangesIfIdle(tunnelActive: { @MainActor in
            manager.isCapturing = true
            return false
        })
        #expect(try files(in: folder) == Set(names))
    }

    @Test func purgeRemovesOnlyTheOldExchangesWhenIdle() async throws {
        let old = try container(days: 8); defer { try? FileManager.default.removeItem(at: old) }
        await PacketCaptureManager(container: old).purgeExpiredExchangesIfIdle(tunnelActive: { false })
        #expect(try files(in: old) == Set(names).subtracting(["exchanges.log"]))
        let recent = try container(days: 6); defer { try? FileManager.default.removeItem(at: recent) }
        await PacketCaptureManager(container: recent).purgeExpiredExchangesIfIdle(tunnelActive: { false })
        #expect(try files(in: recent) == Set(names))
    }
}
