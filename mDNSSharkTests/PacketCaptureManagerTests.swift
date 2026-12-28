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
