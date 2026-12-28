import Testing
import Foundation
@testable import mDNSShark

@Suite("The few devices note shows only after a full Wi-Fi scan that found nothing else")
struct FewDevicesHintTests {
    private let own: Set<String> = ["192.168.1.20", "fe80::1"]
    private let done = FewDevicesHint.Scan(isScanning: false, completed: true, isShort: false, permission: .granted, isDenied: false, isOnWiFi: true)

    private func device(_ ip: String, gateway: Bool? = nil) -> DiscoveredDevice {
        var device = DiscoveredDevice(hostname: ip, ipAddress: ip, addresses: [ip])
        device.isDefaultGateway = gateway
        return device
    }

    private func shows(_ devices: [DiscoveredDevice], services: Int = 0, _ change: (inout FewDevicesHint.Scan) -> Void = { _ in }) -> Bool {
        var scan = done
        change(&scan)
        return FewDevicesHint.shows(scan: scan, devices: devices, ownKeys: own, unattachedServices: services)
    }

    @Test func showsForThisPhoneAndTheRouterOnly() {
        #expect(shows([device("192.168.1.20", gateway: false), device("192.168.1.1", gateway: true)]))
        #expect(shows([device("192.168.1.254", gateway: true)]))
        #expect(shows([device("192.168.1.1")]))
        #expect(shows([device("FE80::1%en0")]))
        #expect(shows([]))
    }

    @Test func hiddenWhenAnythingElseWasFound() {
        let router = device("192.168.1.1", gateway: true)
        #expect(!shows([router, device("192.168.1.30", gateway: false)]))
        #expect(!shows([router, device("10.9.0.4", gateway: false)]))
        #expect(!shows([router], services: 1))
    }

    @Test func hiddenUnlessAFullScanFinished() {
        #expect(!shows([]) { $0.isScanning = true })
        #expect(!shows([]) { $0.completed = false })
        #expect(!shows([]) { $0.isShort = true })
    }

    @Test func hiddenWithoutLocalNetworkAccessOrWiFi() {
        #expect(!shows([]) { $0.permission = .denied })
        #expect(!shows([]) { $0.permission = .undetermined })
        #expect(!shows([]) { $0.permission = nil })
        #expect(!shows([]) { $0.isDenied = true })
        #expect(!shows([]) { $0.isOnWiFi = false })
    }

    @Test func wiFiNeedsAnAssignedIPv4AddressOnTheWiFiInterface() {
        func onWiFi(_ type: UInt32?, _ ipv4: [String]) -> Bool {
            LocalInterfaces.ownAddresses(from: [LocalInterfaces.Interface(name: "en0", functionalType: type, ipv4: ipv4, ipv6: ["fe80::1%en0"])]).isOnWiFi
        }
        #expect(onWiFi(LocalInterfaces.wifiInfrastructureType, ["192.168.1.20"]))
        #expect(!onWiFi(nil, ["192.168.1.20"]))
        #expect(!onWiFi(LocalInterfaces.wifiInfrastructureType, []))
        #expect(!onWiFi(LocalInterfaces.wifiInfrastructureType, ["169.254.3.4"]))
    }

    @MainActor
    @Test func onlyAScanThatRanToItsEndCompletes() async throws {
        let scanner = NetworkScanner()
        scanner.discover = { _, _ in }
        scanner.sweep = { _ in }
        #expect(!scanner.lastScanCompleted)
        scanner.scanNetwork(duration: 30)
        scanner.cancelScan()
        #expect(!scanner.lastScanCompleted)
        scanner.scanNetwork(duration: 0.05)
        #expect(!scanner.lastScanCompleted)
        try await Task.sleep(for: .milliseconds(500))
        #expect(scanner.lastScanCompleted)
        scanner.scanNetwork(duration: 30)
        #expect(!scanner.lastScanCompleted)
        scanner.cancelScan()
    }
}
