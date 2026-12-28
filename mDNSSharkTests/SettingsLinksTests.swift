import Testing
import Foundation
@testable import mDNSShark

@Suite("Settings links")
struct SettingsLinksTests {
    @Test @MainActor func privacyAndSupportURLsFollowTheCompanyRule() {
        #expect(SettingsView.privacyURL.absoluteString == "https://shapehaveninnovations.com/privacy")
        #expect(SettingsView.supportURL.absoluteString == "https://shapehaveninnovations.com/support")
    }
}
