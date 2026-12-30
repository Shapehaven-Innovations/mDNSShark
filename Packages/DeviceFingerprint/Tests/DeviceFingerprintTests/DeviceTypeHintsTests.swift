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
        #expect(SamsungTVInfo.parse(Data(reply.utf8)) == SamsungTVInfo(name: "55\" Crystal UHD", model: "UN55X", os: "Tizen"))
        for bad in ["", "[]", #"{"device":{"type":"Speaker","name":"x"}}"#, #"{"device":"Samsung SmartTV"}"#] { #expect(SamsungTVInfo.parse(Data(bad.utf8)) == nil) }
    }

    @Test func makers() {
        #expect(MakerTypeHint.isIoTMaker("Espressif Inc.") && MakerTypeHint.isIoTMaker("Amazon Technologies Inc."))
        #expect(!MakerTypeHint.isIoTMaker("TP-Link Systems Inc.") && !MakerTypeHint.isIoTMaker("Apple, Inc."))
        #expect(MakerTypeHint.isPCAdapterMaker("Intel Corporate") && !MakerTypeHint.isPCAdapterMaker("Intelbras"))
    }
}
