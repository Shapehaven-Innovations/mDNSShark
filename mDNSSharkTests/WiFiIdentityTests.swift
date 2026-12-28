import Testing
@testable import mDNSShark

@Suite("Wi-Fi name")
struct WiFiIdentityTests {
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
