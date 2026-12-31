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

    @Test("name endings can be left out, but never from a name the user typed") func nameEndings() {
        func title(_ host: String, shows: Bool, saved: String? = nil) -> String {
            var device = DiscoveredDevice(hostname: host, ipAddress: "192.168.1.30")
            if let saved {
                device.saved = LANSaved(record: LANRecord(userName: saved, firstSeen: Date(), lastSeen: Date()))
                device.saved?.byAddress = false
            }
            return DeviceRowModel(device: device, findings: [], isOwnPhone: false, showsNameEnding: shows).title
        }
        #expect(title("printer.lan", shows: true) == "printer.lan")
        #expect(title("printer.lan", shows: false) == "printer")
        #expect(title("iPhone.local.", shows: false) == "iPhone")
        #expect(title("console.gl-inet.com", shows: false) == "console.gl-inet.com")
        #expect(title("192.168.1.30", shows: false) == "192.168.1.30")
        #expect(title(".lan", shows: false) == ".lan")
        #expect(title("nas.lan", shows: false, saved: "Office.lan") == "Office.lan")
        let node = TopologyNode(device: DiscoveredDevice(hostname: "printer.lan", ipAddress: "192.168.1.30"))
        #expect(node.accessibilityLabel(showsNameEnding: false).hasPrefix("printer, 192.168.1.30"))
        #expect(node.accessibilityLabel.hasPrefix("printer.lan, 192.168.1.30"))
        let record = LANRecord(firstSeen: Date(), lastSeen: Date(), lastObserved: LANLastObserved(name: "tv.lan"))
        #expect(record.offlineTitle(showsEnding: false) == "tv" && record.offlineTitle(showsEnding: true) == "tv.lan")
    }

    @Test("second line is address, maker and type") func detail() {
        #expect(model(nas).address == "192.168.1.30" && model(nas).maker == "Synology printer")
        var plain = DiscoveredDevice(hostname: "a", ipAddress: "192.168.1.9")
        #expect(model(plain).address == "192.168.1.9" && model(plain).maker.isEmpty)
        plain.hostname = "192.168.1.9"
        #expect(model(plain).address == "192.168.1.9", "every row keeps three lines")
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
    @Test("device count, network and a running scan") func text() {
        #expect(NetworkLine.text(cidr: "192.168.1.0/24", total: 14, isScanning: false) == "14 devices · 192.168.1.0/24")
        #expect(NetworkLine.text(cidr: "192.168.1.0/24", total: 1, isScanning: true) == "1 device · 192.168.1.0/24 · Scanning…")
        #expect(NetworkLine.text(cidr: "Unknown", total: 0, isScanning: false) == "0 devices")
    }
}
