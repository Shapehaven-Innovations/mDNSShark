import Testing
import Foundation
@testable import mDNSShark

@Suite("Export files") struct ExportFileTests {
    private func folder() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("export-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test func stemIsPrefixedAndTimestamped() {
        let stem = ExportFile.stem(kind: "devices", now: Date(timeIntervalSince1970: 1_800_000_000))
        #expect(stem.wholeMatch(of: /mDNSShark-devices-\d{4}-\d\d-\d\d-\d{6}/) != nil)
    }

    @Test func writeCreatesFileWithContent() throws {
        let dir = try folder()
        defer { try? FileManager.default.removeItem(at: dir) }
        let now = Date()
        let url = try ExportFile.write(Data("a".utf8), kind: "devices", ext: "csv", now: now, directory: dir)
        #expect(url.pathExtension == "csv")
        #expect(try Data(contentsOf: url) == Data("a".utf8))
        // A second share in the same second replaces the first.
        #expect(try ExportFile.write(Data("b".utf8), kind: "devices", ext: "csv", now: now, directory: dir) == url)
        #expect(try Data(contentsOf: url) == Data("b".utf8))
    }

    @Test func purgeRemovesOnlyMatchingKind() throws {
        let dir = try folder()
        defer { try? FileManager.default.removeItem(at: dir) }
        for kind in ["devices", "security-report"] { _ = try ExportFile.write(Data(), kind: kind, ext: "txt", directory: dir) }
        for name in ["mDNSShark-2026-12-28-070000.pcap", "mDNSShark-devices-notes.txt"] {
            try Data().write(to: dir.appendingPathComponent(name))
        }
        #expect(ExportFile.purgeStale(kind: "devices", directory: dir) == 1)
        let left = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(left.count == 3)
        #expect(!left.contains { $0.hasPrefix("mDNSShark-devices-2") })
    }

    @Test func csvEscapesQuotesNewlinesAndFormulas() {
        #expect(ExportFile.csvField("Sonos, Roam") == "\"Sonos, Roam\"")
        #expect(ExportFile.csvField("He said \"hi\"") == "\"He said \"\"hi\"\"\"")
        #expect(ExportFile.csvField("line\nbreak") == "\"line\nbreak\"")
        #expect(ExportFile.csvField("=HYPERLINK(\"x\")") == "\"'=HYPERLINK(\"\"x\"\")\"")
        #expect(ExportFile.csvField("plain") == "plain")
    }

    @Test(arguments: ["=1+1", "+1", "-1", "@SUM(A1)", "\t=1", "＝1+1"])
    func csvDefusesEveryFormulaStart(_ value: String) {
        #expect(ExportFile.csvField(value) == "'" + value)
    }
}
