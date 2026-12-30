import Testing
import Foundation
@testable import mDNSShark

@Suite("Device row")
struct DeviceRowModelTests {
    private func model(_ device: DiscoveredDevice, findings: Int = 0, own: Bool = false) -> DeviceRowModel {
        let list = (0..<findings).map { n in
            SecurityFinding(deviceID: device.id, deviceName: "x", deviceIcon: "x", severity: .warning, title: "\(n)",
                            description: "", recommendation: "", source: .portRule)
        }
        return DeviceRowModel(device: device, findings: list, isOwnPhone: own)
    }

    private var nas: DiscoveredDevice {
        DiscoveredDevice(hostname: "nas.local", ipAddress: "192.168.1.30", macAddress: "00:11:32:5c:9a:04", manufacturer: "Synology",
                         bonjourServices: [BonjourService(serviceType: "_ipp._tcp", serviceName: "x", port: 631)], probesSettled: true)
    }

    @Test("title is the saved name, then the host name, then the address") func title() {
        var record = LANSaved(record: LANRecord(userName: "Office", firstSeen: Date(), lastSeen: Date()))
        record.byAddress = false
        var device = nas
        #expect(model(device).title == "nas.local")
        device.saved = record
        #expect(model(device).title == "Office")
        #expect(model(DiscoveredDevice(hostname: "192.168.1.9", ipAddress: "192.168.1.9")).title == "192.168.1.9")
    }

    @Test("second line is address, maker and type") func detail() {
        #expect(model(nas).detail == "192.168.1.30 · Synology printer")
        var plain = DiscoveredDevice(hostname: "a", ipAddress: "192.168.1.9")
        #expect(model(plain).detail == "192.168.1.9")
        plain.hostname = "192.168.1.9"
        #expect(model(plain).detail == nil)
    }

    @Test("the MAC line is the literal address, or says why there is none") func mac() {
        #expect(model(nas).mac == "00:11:32:5c:9a:04")
        let bare = DiscoveredDevice(hostname: "a", ipAddress: "192.168.1.9")
        #expect(model(bare).mac == "MAC unknown")
        #expect(model(bare, own: true).mac == "MAC not readable by iOS")
    }

    @Test("the badge counts findings and never calls an unchecked device clean") func badge() {
        #expect(model(nas).badge == "No findings")
        #expect(model(nas, findings: 1).badge == "1 warning")
        #expect(model(nas, findings: 2).badge == "2 warnings")
        #expect(model(nas, findings: 2).status == .warning)
        var pending = nas
        pending.probesSettled = false
        #expect(model(pending).badge == "Pending")
        var away = nas
        away.isOnLocalSubnet = false
        #expect(model(away).badge == "No findings")
        #expect(model(away).status == .noFindings)
        #expect(model(away, findings: 1).badge == "1 warning" && model(away, findings: 1).status == .warning)
        var refused = nas
        refused.probeRefused = true
        #expect(model(refused).badge == "Not checked")
    }

    @Test("the badge names the worst severity and counts only that one") func badgeSeverity() {
        func badge(_ severities: [Severity], source: FindingSource = .portRule) -> String {
            let found = severities.map {
                SecurityFinding(deviceID: nas.id, deviceName: "nas", deviceIcon: "tv", severity: $0, title: "t", description: "d", recommendation: "r", source: source)
            }
            return DeviceRowModel(device: nas, findings: found, isOwnPhone: false).badge
        }
        #expect(badge([.informational, .informational, .informational]) == "3 informational")
        #expect(badge([.informational, .warning]) == "1 warning")
        #expect(badge([.informational, .warning, .critical]) == "1 critical")
        #expect(badge([.warning], source: .vendorAdvisory) == "1 advisory")
        func accepted(_ severity: Severity, settled: Bool = true) -> DeviceRowModel {
            var device = nas
            device.probesSettled = settled
            var finding = SecurityFinding(deviceID: nas.id, deviceName: "nas", deviceIcon: "tv", severity: severity, title: "t", description: "d", recommendation: "r", source: .portRule)
            finding.acceptedAt = Date()
            return DeviceRowModel(device: device, findings: [finding], isOwnPhone: false)
        }
        #expect(accepted(.informational).badge == "1 informational" && accepted(.informational).status == .informational)
        #expect(accepted(.warning).badge == "1 accepted" && accepted(.warning).status == .accepted)
        #expect(accepted(.warning, settled: false).badge == "Pending")
    }

    @Test("marks that change how a row is read stay on it") func marks() {
        var device = nas
        #expect(model(device).marks.isEmpty)
        device.isOnLocalSubnet = false
        #expect(model(device).marks.map(\.text) == ["Other network"])
    }
}

@Suite("Network line")
struct NetworkLineTests {
    @Test("network, device count and status counts") func full() {
        let line = NetworkLine(cidr: "192.168.1.0/24", total: 14, counts: [.noFindings: 11, .warning: 3], isScanning: false)
        #expect(line.network == "192.168.1.0/24 · 14 devices")
        #expect(line.statuses.map(\.text) == ["11 no findings", "3 warning"])
        #expect(line.activity == nil)
        #expect(line.accessibilityLabel == "192.168.1.0/24 · 14 devices, 11 no findings, 3 warning")
    }
    @Test("a running scan replaces the counts") func scanning() {
        let line = NetworkLine(cidr: "192.168.1.0/24", total: 1, counts: [.noFindings: 1], isScanning: true)
        #expect(line.network == "192.168.1.0/24 · 1 device")
        #expect(line.statuses.isEmpty)
        #expect(line.activity == "Scanning…")
    }
    @Test("an unknown subnet is left out") func unknownSubnet() {
        #expect(NetworkLine(cidr: "Unknown", total: 0, counts: [:], isScanning: false).network == "0 devices")
    }
    @Test("devices still being checked are counted as pending") func pending() {
        let line = NetworkLine(cidr: "10.0.0.0/24", total: 3, counts: [.pending: 2, .noFindings: 1], isScanning: false)
        #expect(line.statuses.map(\.text) == ["1 no findings", "2 pending"])
    }
}
