import Foundation
import Network
import Testing
@testable import mDNSShark

@Suite("The scan can go around the capture")
struct ScanRouteTests {
    private static let loopback = if_nametoindex("lo0")

    private func boundInterface(of sock: Int32) -> UInt32 {
        var index: UInt32 = 0, length = socklen_t(MemoryLayout<UInt32>.size)
        getsockopt(sock, IPPROTO_IP, IP_BOUND_IF, &index, &length)
        return index
    }

    @Test("only a LAN capture with the switch on asks for the interface",
          arguments: [(false, true, true), (true, false, true), (true, true, false)])
    func anyConditionOffKeepsTheRoute(capturing: Bool, lan: Bool, leavesOut: Bool) {
        var asked = false
        let index = ScanRoute.wifiIndex(isCapturing: capturing, includesLAN: lan, leavesOutScan: leavesOut) { asked = true; return [] }
        #expect(index == nil && !asked)
    }

    @Test func withoutWiFiTheRouteIsKept() {
        #expect(ScanRoute.wifiIndex(isCapturing: true, includesLAN: true, leavesOutScan: true) { [] } == nil)
    }

    @Test("the Wi-Fi interface is used only with an address from the network", arguments: [("192.168.1.5", true), ("169.254.1.5", false)])
    func onWiFiTheIndexIsThePrimaryInterface(address: String, isUsed: Bool) {
        let wifi = LocalInterfaces.Interface(name: "lo0", functionalType: LocalInterfaces.wifiInfrastructureType, ipv4: [address], ipv6: [])
        let index = ScanRoute.wifiIndex(isCapturing: true, includesLAN: true, leavesOutScan: true) { [wifi] }
        #expect(index == (isUsed ? Self.loopback : nil) && Self.loopback != 0)
    }

    @Test func connectionsAreTiedOnlyWhileARouteIsSet() {
        let route = ScanRoute()
        let parameters = NWParameters.tcp
        #expect(!route.apply(to: parameters) && parameters.requiredInterfaceType == .other)
        route.set(wifiIndex: 1)
        #expect(route.apply(to: parameters) && parameters.requiredInterfaceType == .wifi)
        route.set(wifiIndex: nil)
        #expect(!route.apply(to: .tcp))
    }

    @Test func socketsAreBoundOrLeftAlone() {
        let route = ScanRoute()
        let sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        defer { close(sock) }
        #expect(!route.bind(sock) && boundInterface(of: sock) == 0)
        // No such interface, so the probe counts as captured.
        route.set(wifiIndex: 60_000)
        #expect(!route.bind(sock) && boundInterface(of: sock) == 0)
        route.set(wifiIndex: Self.loopback)
        #expect(route.bind(sock) && boundInterface(of: sock) == Self.loopback)
    }

    @Test func aDirectProbeIsNotRecorded() {
        let ledger = ScanTrafficLedger()
        #expect(ledger.record(ip: "192.168.1.20", port: 554, isDirect: true) == nil && !ledger.hasProbes)
        #expect(ledger.record(ip: "192.168.1.20", port: 554, isDirect: false) != nil && ledger.hasProbes)
    }

    @Test func theSwitchIsOnUntilSomeoneTurnsItOff() throws {
        let name = "ScanRouteTests"
        let defaults = try #require(UserDefaults(suiteName: name))
        defer { defaults.removePersistentDomain(forName: name) }
        defaults.removePersistentDomain(forName: name)
        #expect(ScanRoute.leavesOutScan(in: defaults))
        defaults.set(false, forKey: "hideOwnScanTraffic")
        #expect(!ScanRoute.leavesOutScan(in: defaults))
    }
}
