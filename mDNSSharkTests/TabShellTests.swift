import Testing
@testable import mDNSShark

@Suite("Tab shell")
struct TabShellTests {
    private func banners(_ tab: AppTab, denied: Bool = false, tls: String = "", onboarding: Bool = false) -> [TabShell.Banner] {
        TabShell.banners(for: tab, localNetworkDenied: denied, tlsError: tls, onboarding: onboarding)
    }

    @Test("each banner shows only on the tabs it is about") func bannersShowOnlyOnTheirTabs() {
        #expect(AppTab.allCases.filter { banners($0, denied: true) == [.localNetworkDenied] } == [.topology, .devices, .security])
        #expect(AppTab.allCases.filter { banners($0, tls: "dropped") == [.tlsError("dropped")] } == [.packets])
        #expect(AppTab.allCases.filter { banners($0, onboarding: true) == [.onboarding] } == [.devices])
    }

    @Test("nothing to say, no banner") func quiet() {
        for tab in AppTab.allCases { #expect(banners(tab).isEmpty) }
    }

    @Test("the Local Network warning comes before the first-launch note") func order() {
        #expect(banners(.devices, denied: true, onboarding: true) == [.localNetworkDenied, .onboarding])
    }
}
