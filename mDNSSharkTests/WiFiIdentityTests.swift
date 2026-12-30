import Foundation
import NetworkExtension
import Testing
@testable import mDNSShark

@Suite("Wi-Fi name")
struct WiFiIdentityTests {
    @Test func aNetworkSavedBeforeSecurityWasReadStillLoads() throws {
        #expect(try JSONDecoder().decode(WiFiNetwork.self, from: Data(#"{"ssid":"Example"}"#.utf8)) == WiFiNetwork(ssid: "Example"))
        #expect(WiFiSecurity(.open) == .open && WiFiSecurity(.WEP) == .wep && WiFiSecurity(.unknown) == nil)
    }

    @MainActor @Test func aNewScanForgetsTheLastNetwork() {
        let vm = NetworkScanViewModel(ownAddresses: { .init() }, probe: { _, _ in })
        vm.noteWiFi(WiFiNetwork(ssid: "Cafe", security: .open))
        #expect(vm.wifiThisScan?.security == .open)
        vm.resetForNewScan()
        #expect(vm.wifiThisScan == nil)
    }

    @Test func theNameIsNotReadWithoutACaptureProfile() async {
        var calls = 0
        let network = WiFiNetwork(ssid: "Example")
        #expect(await WiFiIdentity.current(tunnelInstalled: false) { calls += 1; return network } == nil)
        #expect(calls == 0)
        #expect(await WiFiIdentity.current(tunnelInstalled: true) { calls += 1; return network } == network)
        #expect(calls == 1)
        #expect(await WiFiIdentity.current(tunnelInstalled: true) { WiFiNetwork(ssid: "") } == nil)
    }
}
