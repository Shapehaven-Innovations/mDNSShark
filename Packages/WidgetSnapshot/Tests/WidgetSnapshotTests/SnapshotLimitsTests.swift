import Testing
import Foundation
@testable import WidgetSnapshot

@Suite("Snapshot limits")
struct SnapshotLimitsTests {
    @Test("ring keeps the newest 12, newest last")
    func ringKeeps12() {
        var h: [ScanSample] = []
        for i in 0..<15 { h = WidgetSnapshot.appending(ScanSample(at: Date(timeIntervalSince1970: Double(i)), counts: .zero), to: h) }
        #expect(h.count == 12)
        #expect(h.first?.at == Date(timeIntervalSince1970: 3))
        #expect(h.last?.at == Date(timeIntervalSince1970: 14))
    }

    static func big() -> WidgetSnapshot {
        let long = String(repeating: "h", count: 2000)
        let briefs = (0..<12).map { i in
            DeviceBrief(key: "k\(i)", name: long, ip: "192.168.1.\(i)", symbol: "tv", firstSeen: Date(timeIntervalSince1970: Double(i)), lastSeen: nil)
        }
        let history = (0..<12).map { ScanSample(at: Date(timeIntervalSince1970: Double($0)), counts: .zero) }
        return WidgetSnapshot(version: 1, scannedAt: Date(timeIntervalSince1970: 100), subnet: nil, counts: .zero,
                              typeCounts: [:], history: history, newDevices: Array(briefs.prefix(6)))
    }

    static func size(_ s: WidgetSnapshot) -> Int { (try? SnapshotCoding.encode(s).count) ?? 0 }

    @Test("trimmedToFit drops new devices, then the oldest history")
    func trimOrder() {
        let s = Self.big()

        var b = s
        b.newDevices = Array(s.newDevices.prefix(3))
        let outB = s.trimmedToFit(maxBytes: Self.size(b))
        #expect(outB.newDevices.count < 6)
        #expect(outB.history.count == 12)

        var c = s
        c.newDevices = []
        c.history = Array(s.history.suffix(7))
        let outC = s.trimmedToFit(maxBytes: Self.size(c))
        #expect(outC.newDevices.isEmpty)
        #expect(outC.history.count < 12)
        #expect(outC.history.last == s.history.last)

        let small = SnapshotCodingTests.sample
        #expect(small.trimmedToFit() == small)
    }

    @Test("trimmedToFit never drops the Bluetooth summary")
    func trimmedToFitKeepsBluetooth() {
        var s = Self.big()
        let summary = BluetoothSummary(scannedAt: Date(timeIntervalSince1970: 90), nearby: 4)
        s.bluetooth = summary
        let out = s.trimmedToFit(maxBytes: 200)
        #expect(out.bluetooth == summary)
        #expect(out.newDevices.isEmpty)
        #expect(out.history.isEmpty)
    }
}
