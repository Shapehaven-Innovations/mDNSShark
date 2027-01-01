import XCTest
@testable import DeviceFingerprint

final class SSDPDeviceDescriptionTests: XCTestCase {
    func test_parsesManufacturerModelSerial() {
        let xml = """
        <?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <manufacturer>Synology Inc.</manufacturer>
            <modelName>DS920+</modelName>
            <serialNumber>ABC123</serialNumber>
          </device>
        </root>
        """.data(using: .utf8)!

        let info = SSDPDeviceDescription.parse(xml)
        XCTAssertEqual(info?.manufacturer, "Synology Inc.")
        XCTAssertEqual(info?.modelName, "DS920+")
        XCTAssertEqual(info?.serialNumber, "ABC123")
    }

    func test_deviceTypeIsKeptAsReceived_rootFirst() {
        let xml = "<root><device><deviceType>reef-ato</deviceType><modelName>RSATO+</modelName><manufacturer>RedSea</manufacturer>"
            + "<deviceList><device><deviceType>other</deviceType></device></deviceList></device></root>"
        let info = SSDPDeviceDescription.parse(Data(xml.utf8))
        XCTAssertEqual(info?.deviceType, "reef-ato")
        XCTAssertEqual(info?.manufacturer, "RedSea")
    }

    func test_missingFields_areNilNotCrash() {
        let xml = "<root><device><modelName>Thing</modelName></device></root>".data(using: .utf8)!
        let info = SSDPDeviceDescription.parse(xml)
        XCTAssertNil(info?.manufacturer)
        XCTAssertEqual(info?.modelName, "Thing")
    }

    func test_malformedXML_returnsNil() {
        XCTAssertNil(SSDPDeviceDescription.parse(Data("not xml at all".utf8)))
    }

    func test_nestedEmbeddedDevices_rootDeviceValuesWin() {
        // Modeled on the UPnP Internet Gateway Device template: a router's
        // root <device> is followed by <deviceList> containing embedded
        // sub-devices (WANDevice, WANConnectionDevice) each with their own
        // manufacturer/modelName/serialNumber. The root device's values must
        // win, not the last one seen in document order.
        let xml = """
        <?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
            <manufacturer>Netgear</manufacturer>
            <modelName>Nighthawk R7000</modelName>
            <serialNumber>ROOT-SERIAL-1</serialNumber>
            <deviceList>
              <device>
                <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
                <manufacturer>Embedded WAN Inc.</manufacturer>
                <modelName>WANDevice</modelName>
                <serialNumber>WAN-SERIAL-2</serialNumber>
                <deviceList>
                  <device>
                    <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
                    <manufacturer>Embedded WANConnection Inc.</manufacturer>
                    <modelName>WANConnectionDevice</modelName>
                    <serialNumber>WANCONN-SERIAL-3</serialNumber>
                  </device>
                </deviceList>
              </device>
            </deviceList>
          </device>
        </root>
        """.data(using: .utf8)!

        let info = SSDPDeviceDescription.parse(xml)
        XCTAssertEqual(info?.manufacturer, "Netgear")
        XCTAssertEqual(info?.modelName, "Nighthawk R7000")
        XCTAssertEqual(info?.serialNumber, "ROOT-SERIAL-1")
    }

    func test_friendlyNameIsPlainTextRootWinsAndIsWhole() {
        let long = String(repeating: "x", count: 200)
        let xml = """
        <?xml version="1.0"?>
        <root><device><friendlyName>  Living\tRoom   TV </friendlyName><modelName>M</modelName>
        <deviceList><device><friendlyName>Embedded</friendlyName></device></deviceList></device></root>
        """
        XCTAssertEqual(SSDPDeviceDescription.parse(Data(xml.utf8))?.friendlyName, "Living Room TV")
        let whole = "<root><device><friendlyName>\(long)</friendlyName></device></root>"
        XCTAssertEqual(SSDPDeviceDescription.parse(Data(whole.utf8))?.friendlyName, long)
    }

    private func parse(_ device: String) -> SSDPDescriptionInfo? { SSDPDeviceDescription.parse(Data("<root><device>\(device)</device></root>".utf8)) }

    func test_aBareAmpersandIsText() {
        XCTAssertEqual(parse("<friendlyName>TV & Sound</friendlyName>")?.friendlyName, "TV & Sound")
        XCTAssertEqual(parse("<friendlyName>A &amp; B &#38; C &nbsp; <![CDATA[D & E]]></friendlyName>")?.friendlyName, "A & B & C &nbsp; D & E")
    }

    func test_whatCameBeforeAnErrorIsKept() {
        XCTAssertEqual(SSDPDeviceDescription.parse(Data("<root><device><modelName>AC-1</modelName><serialNumber>12".utf8))?.modelName, "AC-1")
        XCTAssertEqual(SSDPDeviceDescription.parse(Data("<root><device><modelName>AC-1</modelName><friendlyName>Caf".utf8) + Data([0xE9]) + Data("</friendlyName></device></root>".utf8))?.friendlyName, "Café")
    }

    func test_aWebPageIsNoDescription() {
        XCTAssertNil(SSDPDeviceDescription.parse(Data("<html><head><title>Login</title></head></html>".utf8)))
    }

    func test_oneFieldIsEnough() {
        XCTAssertEqual(parse("<deviceType>reef-ato</deviceType>")?.deviceType, "reef-ato")
    }
}
