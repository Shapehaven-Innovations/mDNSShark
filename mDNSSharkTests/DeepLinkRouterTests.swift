import Testing
import Foundation
import WidgetSnapshot
@testable import mDNSShark

@MainActor
@Suite("DeepLinkRouter")
struct DeepLinkRouterTests {
    let tv = DiscoveredDevice(hostname: "Living Room", ipAddress: "192.168.1.34", macAddress: "aa:bb:cc:dd:ee:ff")
    let nas = DiscoveredDevice(hostname: "nas", ipAddress: "192.168.1.40", addresses: ["192.168.1.40", "192.168.1.41"])

    @Test("every tab parses, case-insensitively") func tabs() {
        for tab in AppTab.allCases {
            #expect(DeepLinkRouter.parse(URL(string: "mdnsshark://tab/\(tab.rawValue.lowercased())")!) == .tab(tab))
        }
        #expect(DeepLinkRouter.parse(URL(string: "mdnsshark://tab/Security")!) == .tab(.security))
    }
    @Test("five tabs, in bar order") func tabOrder() {
        #expect(AppTab.allCases.map(\.rawValue) == ["Topology", "Devices", "Security", "Packets", "Analysis"])
    }
    @Test("the old settings link opens the Settings sheet") func settingsLink() {
        let url = URL(string: "mdnsshark://tab/settings")!
        #expect(DeepLinkRouter.parse(url) == .settings)
        #expect(DeepLinkRouter().open(url, devices: [], isScanning: false) == .settings)
    }
    @Test("a Devices link clears the last device link, so it lands on the list") func devicesLinkClearsDevice() {
        let r = DeepLinkRouter()
        _ = r.open(URL(string: "mdnsshark://device?mac=aa:bb:cc:dd:ee:ff")!, devices: [tv], isScanning: false)
        _ = r.open(WidgetLink.devicesTab, devices: [tv], isScanning: false)
        #expect(r.deviceLinkID == nil)
    }
    @Test("device links carry mac and ip") func deviceParse() {
        #expect(DeepLinkRouter.parse(URL(string: "mdnsshark://device?mac=AA:BB:CC:DD:EE:FF&ip=192.168.1.34")!)
                == .device(DeviceTarget(mac: "AA:BB:CC:DD:EE:FF", ip: "192.168.1.34")))
        #expect(DeepLinkRouter.parse(URL(string: "mdnsshark://device")!) == .tab(.devices))
    }
    @Test("unknown hosts, tabs and schemes are ignored") func unknown() {
        #expect(DeepLinkRouter.parse(URL(string: "mdnsshark://settings/x")!) == nil)
        #expect(DeepLinkRouter.parse(URL(string: "mdnsshark://tab/nope")!) == nil)
        #expect(DeepLinkRouter.parse(URL(string: "https://tab/devices")!) == nil)
    }
    @Test("MAC wins over IP") func macBeforeIP() {
        #expect(DeepLinkRouter.match(DeviceTarget(mac: "AA:BB:CC:DD:EE:FF", ip: "192.168.1.40"), in: [nas, tv])?.id == tv.id)
    }
    @Test("IP matches any listed address") func ipFallback() {
        #expect(DeepLinkRouter.match(DeviceTarget(mac: "00:00:00:00:00:01", ip: "192.168.1.41"), in: [tv, nas])?.id == nas.id)
        #expect(DeepLinkRouter.match(DeviceTarget(mac: nil, ip: "192.168.1.99"), in: [tv, nas]) == nil)
    }
    @Test("open selects the tab and lands on a matched device") func openMatched() {
        let r = DeepLinkRouter()
        #expect(r.open(URL(string: "mdnsshark://device?mac=aa:bb:cc:dd:ee:ff")!, devices: [tv], isScanning: false) == .tab(.devices))
        #expect(r.deviceLinkID == tv.id)
        #expect(r.open(URL(string: "mdnsshark://tab/security")!, devices: [], isScanning: false) == .tab(.security))
        #expect(r.open(URL(string: "mdnsshark://bogus")!, devices: [], isScanning: false) == nil)
    }
    @Test("a cold-launch link waits for the scan to find the device") func pendingResolvesDuringScan() {
        let r = DeepLinkRouter()
        _ = r.open(URL(string: "mdnsshark://device?mac=aa:bb:cc:dd:ee:ff")!, devices: [], isScanning: false)
        #expect(r.deviceLinkID == nil)
        r.devicesChanged([tv])
        #expect(r.deviceLinkID == tv.id)
        #expect(r.pendingTarget == nil)
    }
    @Test("scan end drops a link that never matched") func pendingDroppedAtScanEnd() {
        let r = DeepLinkRouter()
        _ = r.open(URL(string: "mdnsshark://device?ip=192.168.1.99")!, devices: [], isScanning: true)
        r.scanFinished()
        r.devicesChanged([DiscoveredDevice(hostname: "late", ipAddress: "192.168.1.99")])
        #expect(r.deviceLinkID == nil)
    }
    @Test("leaving Devices drops a link that has not opened yet, matched or still waiting") func cancelDropsLink() {
        let r = DeepLinkRouter()
        let link = URL(string: "mdnsshark://device?mac=aa:bb:cc:dd:ee:ff")!
        _ = r.open(link, devices: [tv], isScanning: false)
        r.cancelLink()
        #expect(r.deviceLinkID == nil)
        _ = r.open(link, devices: [], isScanning: true)
        r.cancelLink()
        r.devicesChanged([tv])
        #expect(r.deviceLinkID == nil)
    }
    @Test("an idle miss with rows does not wait") func idleMissDoesNotWait() {
        let r = DeepLinkRouter()
        _ = r.open(URL(string: "mdnsshark://device?ip=192.168.1.99")!, devices: [tv], isScanning: false)
        #expect(r.pendingTarget == nil)
    }
    @Test("the widget link parses to the Devices tab") func widgetLink() {
        #expect(DeepLinkRouter.parse(WidgetLink.devicesTab) == .tab(.devices))
    }
    @Test("the security widget link parses to the Security tab") func securityLink() {
        #expect(DeepLinkRouter.parse(WidgetLink.securityTab) == .tab(.security))
    }
}

@MainActor
@Suite("Links and the tab shell")
struct TabNavigationTests {
    @Test("a link closes the Settings sheet and selects the tab") func linkClosesSettings() {
        var nav = TabNavigation(selected: .topology, showSettings: true)
        nav.go(to: .tab(.devices))
        #expect(nav.selected == .devices)
        #expect(!nav.showSettings)
    }
    @Test("the settings link opens the sheet and keeps the tab") func settingsKeepsTab() {
        var nav = TabNavigation(selected: .packets)
        nav.go(to: .settings)
        #expect(nav.selected == .packets)
        #expect(nav.showSettings)
    }
    @Test("a link to another tab clears both tabs, so no open sheet or pushed screen covers it") func linkClearsBothTabs() {
        var nav = TabNavigation(selected: .topology)
        nav.go(to: .tab(.devices))
        #expect(nav.linkCount(.topology) == 1)
        #expect(nav.linkCount(.devices) == 1)
        #expect(nav.linkCount(.security) == 0)
    }
    @Test("a link to the open tab clears it once, so an open sheet closes") func sameTabLinkClosesItsSheet() {
        var nav = TabNavigation(selected: .devices)
        nav.go(to: .tab(.devices))
        #expect(nav.selected == .devices)
        #expect(nav.linkCount(.devices) == 1)
        #expect(nav.linkCount(.topology) == 0)
    }
    @Test("the settings link clears only the open tab, so its sheet makes room for Settings") func settingsLinkClosesTheTabSheet() {
        var nav = TabNavigation(selected: .packets)
        nav.go(to: .settings)
        #expect(nav.showSettings)
        #expect(nav.linkCount(.packets) == 1)
        #expect(nav.linkCount(.devices) == 0)
    }
    @Test("the settings link with Settings already open changes nothing") func settingsLinkWhileOpen() {
        let open = TabNavigation(selected: .packets, showSettings: true)
        var nav = open
        nav.go(to: .settings)
        #expect(nav == open)
    }
    @Test("tapping a tab, the current one included, resets nothing") func tabTapResetsNothing() {
        var nav = TabNavigation(selected: .devices)
        nav.selected = .devices
        nav.selected = .security
        for tab in AppTab.allCases { #expect(nav.linkCount(tab) == 0) }
    }
}

@Suite("Widget scan request")
struct WidgetScanRequestTests {
    @Test("the widget flag lives in the SharedSettings suite") func sameSuite() {
        #expect(AppGroup.identifier == SharedSettings.suiteName)
    }

    private func defaults() -> UserDefaults {
        let d = UserDefaults(suiteName: "WidgetScanRequestTests.\(UUID().uuidString)")!
        return d
    }
    @MainActor @Test("an unsettled gate consumes the flag without restarting") func unsettledGate() {
        let d = defaults(); let now = Date()
        ScanRequestFlag.stamp(in: d, at: now)
        var calls = 0
        AppCoordinator.consumeScanRequest(from: d, now: now, gateSettled: false) { calls += 1 }
        #expect(calls == 0)
        #expect(d.object(forKey: ScanRequestFlag.key) == nil)
    }
    @MainActor @Test("a settled gate restarts exactly once") func settledGate() {
        let d = defaults(); let now = Date()
        ScanRequestFlag.stamp(in: d, at: now)
        var calls = 0
        AppCoordinator.consumeScanRequest(from: d, now: now, gateSettled: true) { calls += 1 }
        AppCoordinator.consumeScanRequest(from: d, now: now, gateSettled: true) { calls += 1 }
        #expect(calls == 1)
    }
    @MainActor @Test("a stale flag is ignored even when settled") func staleIgnored() {
        let d = defaults(); let now = Date()
        ScanRequestFlag.stamp(in: d, at: now.addingTimeInterval(-300))
        var calls = 0
        AppCoordinator.consumeScanRequest(from: d, now: now, gateSettled: true) { calls += 1 }
        #expect(calls == 0)
    }
}
