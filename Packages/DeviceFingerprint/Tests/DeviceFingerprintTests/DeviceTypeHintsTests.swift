import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("Type hints from names and makers")
struct DeviceTypeHintsTests {
    @Test(arguments: ["55\" Crystal UHD", "[LG] webOS TV QNED80URA", "Samsung Q60 QLED", "Den TV", "BRAVIA 4K VH21"])
    func televisions(name: String) { #expect(TVHint.isTV(name)) }

    @Test(arguments: ["", "TVs-R-Us", "Activity hub", "iPhone-1.lan", "NAS", "Crystal's laptop"])
    func notTelevisions(name: String) { #expect(!TVHint.isTV(name)) }

    @Test func samsungDescription() {
        let reply = #"{"device":{"OS":"Tizen","modelName":"UN55X","name":"55&quot; Crystal UHD","type":"Samsung SmartTV"},"version":"2.0.25"}"#
        let info = SamsungTVInfo.parse(Data(reply.utf8))
        #expect(info?.name == "55\" Crystal UHD" && info?.model == "UN55X" && info?.os == "Tizen" && info?.wifiMAC == nil)
        #expect(info?.leaves.kept.map(\.path) == [["device", "OS"], ["device", "modelName"], ["device", "name"], ["device", "type"], ["version"]])
        func mac(_ text: String) -> String? { SamsungTVInfo.parse(Data(#"{"device":{"type":"Samsung SmartTV","wifiMac":"\#(text)"}}"#.utf8))?.wifiMAC }
        #expect(mac("02:00:5e:00:53:20") == "02:00:5e:00:53:20" && mac("none") == nil && mac("00:00:00:00:00:00") == nil)
        for bad in ["", "[]", #"{"device":{"type":"Speaker","name":"x"}}"#, #"{"device":"Samsung SmartTV"}"#] { #expect(SamsungTVInfo.parse(Data(bad.utf8)) == nil) }
    }

    @Test func makers() {
        #expect(MakerTypeHint.isIoTMaker("Espressif Inc.") && MakerTypeHint.isIoTMaker("Amazon Technologies Inc."))
        #expect(!MakerTypeHint.isIoTMaker("TP-Link Systems Inc.") && !MakerTypeHint.isIoTMaker("Apple, Inc."))
        #expect(MakerTypeHint.isPCAdapterMaker("Intel Corporate") && !MakerTypeHint.isPCAdapterMaker("Intelbras"))
    }
}
