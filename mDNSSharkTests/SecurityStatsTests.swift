import Testing
import Foundation
@testable import mDNSShark

@Suite("Security tiles")
struct SecurityStatsTests {
    private func finding(_ source: FindingSource) -> SecurityFinding {
        SecurityFinding(deviceID: UUID(), deviceName: "x", deviceIcon: "x", severity: .warning, title: "x",
                        description: "", recommendation: "", source: source)
    }

    @Test("tiles read findings and devices with warnings") func tiles() {
        let stats = SecurityStats(findings: [finding(.portRule), finding(.vendorAdvisory)], vulnerableDevices: 3)
        #expect(stats.tiles.map(\.value) == [2, 3])
        #expect(stats.tiles.map(\.label) == ["Findings", "Devices with warnings"])
    }

    @Test("this device's own iOS warning is not a finding") func ownWarning() {
        let stats = SecurityStats(findings: [finding(.thisPhone), finding(.portRule)], vulnerableDevices: 1)
        #expect(stats.tiles.map(\.value) == [1, 1])
        #expect(stats.tiles.map(\.label) == ["Finding", "Device with warnings"])
    }
}
