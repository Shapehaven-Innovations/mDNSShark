import Testing
@testable import DeviceFingerprint

@Suite("Type hints from names and makers")
struct DeviceTypeHintsTests {
    @Test(arguments: ["55\" Crystal UHD", "[LG] webOS TV QNED80URA", "Samsung Q60 QLED", "Den TV", "BRAVIA 4K VH21"])
    func televisions(name: String) { #expect(TVHint.isTV(name)) }

    @Test(arguments: ["", "TVs-R-Us", "Activity hub", "iPhone-1.lan", "NAS", "Crystal's laptop"])
    func notTelevisions(name: String) { #expect(!TVHint.isTV(name)) }

    @Test func makers() {
        #expect(MakerTypeHint.isIoTMaker("Espressif Inc.") && MakerTypeHint.isIoTMaker("Amazon Technologies Inc."))
        #expect(!MakerTypeHint.isIoTMaker("TP-Link Systems Inc.") && !MakerTypeHint.isIoTMaker("Apple, Inc."))
        #expect(MakerTypeHint.isPCAdapterMaker("Intel Corporate") && !MakerTypeHint.isPCAdapterMaker("Intelbras"))
    }
}
