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
        #expect(row.address == "192.0.2.77" && row.maker.isEmpty)
        #expect(DevicePickerSheet.search([device("192.0.2.77", manufacturer: "Espressif Inc.")], query: "espressif").count == 1)
    }

    @Test func mapLabelsKeepTheirEndings() {
        #expect(TopologyNode.mapLabel("router.local") == "router.local")
        #expect(TopologyNode.mapLabel("front-camera-08.local") == "front-camera-08")
        #expect(TopologyNode.mapLabel("front-camera-08.local.") == "front-camera-08")
        #expect(TopologyNode.mapLabel("Espressif device") == "Espressif device")
        #expect(TopologyNode.mapLabel("Kitchen lamp 2 (by address)") == "Kitchen lamp 2")
        #expect(TopologyView.nodeScale(count: 0) == 1.4 && TopologyView.nodeScale(count: 2) == 1.4)
        #expect(TopologyView.nodeScale(count: 3) == 1)
        #expect(TopologyView.nodeScale(count: 11) == 1)
        #expect(TopologyView.nodeScale(count: 40) == 0.5)
    }

    /// At the least height a node (about 74 points, enlarged) still ends above the hub.
    @Test(arguments: [1, 2, 3]) func aSmallMapKeepsItsNodesApart(count: Int) {
        let ring = TopologyView.ring(count: count, in: CGSize(width: 311, height: TopologyView.minCanvasHeight(nodes: count + 1)))
        #expect(ring.radius.height >= 74 * TopologyView.nodeScale(count: count))
        // Of three, the lower two stand half a radius below the hub and must start under its label.
        if count == 3 { #expect(ring.radius.height / 2 >= 74) }
        #expect(ring.labelWidth >= 110 && ring.radius.width + ring.labelWidth / 2 <= 311 / 2 + 0.01)
    }

    /// The outermost nodes, or the hub when it is lowest, touch the top and bottom of the map.
    @Test(arguments: [1, 2, 3, 4, 5, 10, 11]) func theMapFillsItsHeight(count: Int) {
        let ring = TopologyView.ring(count: count, in: CGSize(width: 361, height: 520)), half = 37 * TopologyView.nodeScale(count: count)
        let ys = [ring.hubY] + (0..<count).map { ring.hubY - ring.radius.height * cos(2 * .pi / CGFloat(count) * CGFloat($0)) }
        #expect(abs((ys.min() ?? 0) - half) < 0.01 && abs((ys.max() ?? 0) - (520 - half)) < 0.01)
    }

    /// Zero for a hub alone, minus one for services without any device.
    @Test(arguments: [-1, 0]) func aLoneNodeIsCentred(count: Int) {
        #expect(TopologyView.ring(count: count, in: CGSize(width: 361, height: 520)).hubY == 260)
    }

    /// The top node's label sits beside the boxes of its two neighbours.
    @Test(arguments: [5, 8, 10, 11, 22, 40], [256.0, 311, 361]) func mapLabelsStayClearOfTheNextBox(count: Int, width: Double) {
        let ring = TopologyView.ring(count: count, in: CGSize(width: width, height: 470))
        let toNextBox = sin(2 * .pi / CGFloat(count)) * ring.radius.width - 20 * TopologyView.nodeScale(count: count)
        #expect(ring.labelWidth / 2 <= toNextBox + 0.01)
        // Past 22 devices the boxes stop shrinking, so the names get too short to read but still cover nothing.
        #expect(ring.labelWidth > (count > 22 ? 0 : 20))
        #expect(ring.radius.width + ring.labelWidth / 2 <= width / 2 + 0.01)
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
