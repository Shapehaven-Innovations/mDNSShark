import Testing
import AVFAudio
@testable import mDNSShark

@Suite("Audio ports and controllers") struct SystemConnectionTests {
    @Test func onlyBluetoothPortsCount() {
        #expect(SystemConnection.audio(port: .headphones, name: "Headphones", uid: "Wired") == nil)
        #expect(SystemConnection.audio(port: .builtInSpeaker, name: "Speaker", uid: "Speaker") == nil)
        #expect(SystemConnection.audio(port: .bluetoothA2DP, name: "JBL Flip 5", uid: "u") == SystemConnection(kind: .audio, name: "JBL Flip 5", uid: "u", portType: "A2DP"))
        #expect(SystemConnection.audio(port: .bluetoothHFP, name: "Car", uid: "u")?.portType == "HFP")
        #expect(SystemConnection.audio(port: .bluetoothLE, name: "Aid", uid: "u")?.portType == "LE Audio")
    }

    @Test func aControllerWithoutAVendorNameHasItsCategory() {
        #expect(SystemConnection.controller(vendorName: nil, category: "MFi").name == "MFi")
    }
}
