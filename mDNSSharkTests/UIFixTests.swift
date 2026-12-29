import Testing
import Foundation
import UIKit
@testable import mDNSShark

@Suite("Names, notices and links")
@MainActor
struct UIFixTests {
    private func device(_ name: String, manufacturer: String?) -> DiscoveredDevice {
        DiscoveredDevice(hostname: name, ipAddress: "192.0.2.77", manufacturer: manufacturer)
    }

    @Test func aDeviceKnownOnlyByItsMakerIsNamedAfterIt() {
        #expect(device("192.0.2.77", manufacturer: "Espressif Inc.").listName == "Espressif device")
        #expect(device("192.0.2.77", manufacturer: nil).listName == "192.0.2.77")
        #expect(device("plug.local", manufacturer: "Espressif Inc.").listName == "plug.local")
        #expect(device("192.0.2.77", manufacturer: "Verifone, Inc.").listName == "192.0.2.77")
        let row = DeviceRowModel(device: device("192.0.2.77", manufacturer: "Espressif Inc."), findings: [], isOwnPhone: false)
        #expect(row.title == "Espressif device")
        #expect(row.detail == "192.0.2.77")
        #expect(DevicePickerSheet.search([device("192.0.2.77", manufacturer: "Espressif Inc.")], query: "espressif").count == 1)
    }

    @Test func mapLabelsKeepTheirEndings() {
        #expect(TopologyNode.mapLabel("router.local") == "router.local")
        #expect(TopologyNode.mapLabel("warehouse-camera-08.local") == "wareho…era-08")
        #expect(TopologyNode.mapLabel("warehouse-camera-08.local.") == "wareho…era-08")
        #expect(TopologyNode.mapLabel("living-room.local") == "living-room")
        #expect(TopologyNode.mapLabel("Espressif device") == "Espressif device")
        #expect(TopologyNode.mapLabel("Hewlett Packard device") == "Hewlett … device")
        #expect(TopologyNode.mapLabel("Kitchen lamp 2 (by address)") == "Kitchen lamp 2")
        #expect(TopologyView.nodeScale(count: 0) == 1)
        #expect(TopologyView.nodeScale(count: 11) == 1)
        #expect(TopologyView.nodeScale(count: 40) == 0.5)
    }

    @Test func aDroppedSessionReadsAsOneLine() {
        #expect(SharedSettings.userFacingTLSDropMessage("TLS to api.example.com:443 failed: NWError -9806 state=waiting") == "Could not read api.example.com")
        #expect(SharedSettings.userFacingTLSDropMessage("Upstream to 192.0.2.1:443 (sni api.example.com) not ready (waiting)") == "Could not read api.example.com")
        #expect(SharedSettings.userFacingTLSDropMessage("sec_identity_create returned nil for api.example.com") == "Could not read api.example.com")
        #expect(SharedSettings.userFacingTLSDropMessage("NWListener never became ready within 5s") == "Could not read a secure connection")
        #expect(SharedSettings.userFacingTLSDropMessage("TLS inspection is off - subscribe in Settings") == "TLS inspection is off - subscribe in Settings")
        #expect(SharedSettings.userFacingTLSDropMessage("TLS for a.example ended: -9825") == "a.example rejects inspection (certificate pinned).")
    }

    @Test func aLinkIntoSettingsNamesItsRowOnce() {
        var navigation = TabNavigation(selected: .packets)
        navigation.openSettings(at: .responseBodies)
        #expect(navigation.showSettings)
        #expect(navigation.settingsRow == .responseBodies)
        navigation.settingsRowShown()
        #expect(navigation.showSettings && navigation.settingsRow == nil)
        navigation.openSettings(at: .responseBodies)
        navigation.showSettings = false
        #expect(navigation.settingsRow == nil)
    }

    @Test func everyIconHasASpokenNameAndEveryStepASymbol() {
        #expect(LANIconChoices.symbols.filter { LANIconChoices.names[$0] == nil } == [])
        for text in ["password", "auth", "RTSP", "firmware", "Disable", "Restrict", "Other"] {
            let finding = SecurityFinding(deviceID: UUID(), deviceName: "x", deviceIcon: "x", severity: .warning, title: "x", description: "",
                                          recommendation: text + ".", source: .portRule)
            #expect(UIImage(systemName: finding.steps[0].symbol) != nil)
        }
    }

    @Test func exportTitleCounts() {
        #expect(HARExportSheet.title(1) == "Export 1 request as HAR")
        #expect(HARExportSheet.title(12) == "Export 12 requests as HAR")
    }
}
