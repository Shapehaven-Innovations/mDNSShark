import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("Received values become facts")
struct DeviceFactsTests {
    private func pairs(_ facts: [DeviceFact]) -> [String] { facts.map { "\($0.port.map(String.init) ?? "-") \($0.label): \($0.value)" } }

    @Test func portAnswersKeepTheirLiteralValues() throws {
        let rtsp = try #require(RTSPReply.parse("RTSP/1.0 401 Unauthorized\r\nServer: Example RTSP\r\nPublic: OPTIONS\r\nWWW-Authenticate: Digest realm=\"a\"\r\nWWW-Authenticate: Basic realm=\"a\"\r\n\r\n"))
        let ports = [
            ScannedPort(port: 554, banner: "x", rtsp: rtsp, rawBanner: "x"),
            ScannedPort(port: 80, banner: "x", redirectLocation: "https://192.168.1.20/",
                        httpInfo: HTTPBannerInfo(server: "lighttpd/1.4.59", title: "Login", authRealm: "Camera", statusCode: 301)),
            ScannedPort(port: 22, banner: "SSH-2.0-dropbear\r\n", rawBanner: "SSH-2.0-dropbear\r\n"),
            ScannedPort(port: 53, banner: nil)
        ]
        #expect(pairs(DeviceEnrichmentCoordinator.facts(ports: ports).facts) == [
            "22 Banner: SSH-2.0-dropbear",
            "80 Status: 301", "80 Server: lighttpd/1.4.59", "80 Title: Login", "80 Realm: Camera",
            "554 Status: RTSP/1.0 401 Unauthorized", "554 Server: Example RTSP", "554 Methods: OPTIONS",
            "554 Auth: Digest realm=\"a\"", "554 Auth 2: Basic realm=\"a\""
        ])
    }

    @Test func certificateLandsUnderItsPort() {
        let certificate = TLSCertificateSummary(sha256: "aa", isSelfSigned: true)
        let result = DeviceEnrichmentCoordinator.facts(ports: [ScannedPort(port: 8443, banner: nil, certificate: certificate)])
        #expect(result.certificates == [8443: certificate])
        #expect(result.facts.isEmpty)
    }

    @Test func protocolRepliesAreLiteralAndEmptyOnesGiveNothing() throws {
        let xml = "<root><device><friendlyName>Living Room</friendlyName><modelName>R7000</modelName><serialNumber>3PA00000001</serialNumber></device></root>"
        let info = try #require(SSDPDeviceDescription.parse(Data(xml.utf8)))
        #expect(pairs(DeviceEnrichmentCoordinator.facts(ssdp: info)) == ["- Name: Living Room", "- Model: R7000", "- Serial: 3PA00000001"])
        let jnap = try #require(JNAPHNAPParser.parseJNAP(Data(#"{"result":"OK","output":{"manufacturer":"Linksys","modelNumber":"EA7500","firmwareVersion":"1.1.10.191"}}"#.utf8)))
        #expect(pairs(DeviceEnrichmentCoordinator.facts(jnap: jnap)) == ["- Vendor: Linksys", "- Model: EA7500", "- Firmware: 1.1.10.191", "- result: OK"])
        #expect(DeviceEnrichmentCoordinator.facts(ports: [ScannedPort(port: 80, banner: nil)]).facts.isEmpty)
    }

    @Test func aDescriptionIsKeptWhole() throws {
        let xml = "<root><device><deviceType>urn:a:1</deviceType><friendlyName>TV &amp; Sound</friendlyName><modelNumber>X-200</modelNumber><Server>nginx</Server><UDN/>"
            + "<serviceList><service><serviceType>urn:s:1</serviceType></service><service><serviceType>urn:s:2</serviceType></service></serviceList>"
            + "<presentationURL>/admin</presentationURL><deviceList><device><deviceType>urn:b:1</deviceType><friendlyName>Tuner</friendlyName></device></deviceList></device></root>"
        let info = try #require(SSDPDeviceDescription.parse(Data(xml.utf8)))
        let facts = DeviceEnrichmentCoordinator.facts(ssdp: info, origin: "port 49152")
        #expect(facts.map { "\($0.origin ?? "-") \($0.label): \($0.value)" } == [
            "port 49152 Name: TV & Sound", "port 49152 Model number: X-200", "port 49152 Device type: urn:a:1", "port 49152 Admin page: /admin",
            "port 49152 Service: urn:s:1", "port 49152 Service: urn:s:2", "port 49152 Server: nginx", "port 49152 UDN: (empty)",
            "port 49152, device 2 Name: Tuner", "port 49152, device 2 Device type: urn:b:1"
        ])
        var device = DiscoveredDevice(hostname: "192.0.2.40", ipAddress: "192.0.2.40")
        device.facts = facts
        let evidence = device.recognitionEvidence.values
        #expect(evidence[.upnpType] == ["urn:a:1", "urn:b:1"] && evidence[.productName] == ["TV & Sound", "X-200", "Tuner"] && evidence[.serverHeader] == nil)
        let cut = try #require(SSDPDeviceDescription.parse(Data("<root><device><modelName>AC-1</modelName>".utf8)))
        #expect(pairs(DeviceEnrichmentCoordinator.facts(ssdp: cut)) == ["- Model: AC-1", "- Incomplete: Ends early"])
    }

    @Test func twoPortsThatNameTwoSystemsAreBothKept() {
        let answer = DeviceEnrichmentCoordinator.enrichment(ports: [ScannedPort(port: 8080, banner: "Server: MikroTik RouterOS"), ScannedPort(port: 80, banner: "luci - OpenWrt")])
        #expect(answer.inferredOS == "Linux (OpenWrt, likely)" && answer.openPorts == [80, 8080])
        let merged = DeviceFingerprint.merge(existing: EnrichedFields(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: []), incoming: [answer])
        #expect(merged.systems.count == 2 && merged.systems.map(\.port) == [80, 8080] && merged.inferredOS == merged.systems.first?.value)
        #expect(merged.manufacturers == [SourcedValue(value: "MikroTik", source: .portBanner, port: 8080)])
    }

    @Test func otherValuesNameTheirSource() {
        var device = DiscoveredDevice(hostname: "a", ipAddress: "192.0.2.10", macAddress: "02:00:5e:00:53:01", manufacturer: "Acme", inferredOS: "Linux (likely)")
        let plain = device
        device.macs = [SourcedValue(value: "02:00:5e:00:53:01", source: .arpTableLookup), SourcedValue(value: "02:00:5E:00:53:02", source: .netBIOS)]
        device.manufacturers = [SourcedValue(value: "ACME", source: .arpTableLookup), SourcedValue(value: "Other", source: .ssdpDescription)]
        device.systems = [SourcedValue(value: "Linux (likely)", source: .portBanner, port: 80), SourcedValue(value: "RouterOS (likely)", source: .portBanner, port: 8080)]
        #expect(device.otherMACs.map { ReceivedDetails.label("MAC Address", $0) } == ["MAC Address (NetBIOS)"])
        #expect(device.otherManufacturers.map { ReceivedDetails.label("Manufacturer", $0) } == ["Manufacturer (UPnP)"])
        #expect(device.otherSystems.map { ReceivedDetails.label("System", $0) } == ["System (port 8080)"])
        for edit: (inout DiscoveredDevice) -> Void in [{ $0.macs = device.macs }, { $0.manufacturers = device.manufacturers }, { $0.systems = device.systems }] {
            var changed = plain
            edit(&changed)
            #expect(changed != plain)
        }
    }

    @Test func aSamsungTVKeepsItsOtherAddressBesideTheOneThatAnswered() throws {
        let json = #"{"device":{"type":"Samsung SmartTV","name":"Hall","modelName":"UN55X","OS":"Tizen","wifiMac":"02:00:5e:00:53:20","Server":"nginx","Login page":"x"},"Name":"y"}"#
        let tv = DeviceEnrichmentCoordinator.enrichment(samsungTV: try #require(SamsungTVInfo.parse(Data(json.utf8))))
        let arp = DeviceEnrichment(mac: "02:00:5e:00:53:21", manufacturer: nil, inferredOS: nil, openPorts: [], source: .arpTableLookup)
        let empty = EnrichedFields(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [])
        for incoming in [[tv, arp], [arp, tv]] {
            let merged = DeviceFingerprint.merge(existing: empty, incoming: incoming)
            #expect(merged.mac == "02:00:5e:00:53:21" && Set(merged.macs.map(\.value)) == ["02:00:5e:00:53:20", "02:00:5e:00:53:21"])
        }
        #expect(DeviceFingerprint.merge(existing: empty, incoming: [tv]).mac == "02:00:5e:00:53:20")
        #expect(pairs(tv.facts) == ["- Name: Hall", "- Model: UN55X", "- OS: Tizen", "- Name: y", "- device.Login page: x", "- device.Server: nginx", "- device.type: Samsung SmartTV", "- device.wifiMac: 02:00:5e:00:53:20"])
        var device = DiscoveredDevice(hostname: "192.0.2.40", ipAddress: "192.0.2.40")
        device.facts = tv.facts
        #expect(device.recognitionEvidence.values == [.productName: ["Hall", "UN55X"]])
    }

    @Test func routersKeepEveryField() throws {
        let hnap = try #require(JNAPHNAPParser.parseHNAP(Data("<r><GetDeviceSettingsResult>OK</GetDeviceSettingsResult><ModelName>DIR-1</ModelName><DeviceName>Hall</DeviceName><Name>y</Name></r>".utf8)))
        #expect(pairs(DeviceEnrichmentCoordinator.facts(jnap: hnap)) == ["- Model: DIR-1", "- GetDeviceSettingsResult: OK", "- DeviceName: Hall", "- Name: y"])
        let jnap = try #require(JNAPHNAPParser.parseJNAP(Data(#"{"result":"OK","output":{"modelNumber":"EA1","serialNumber":"1"}}"#.utf8)))
        #expect(pairs(DeviceEnrichmentCoordinator.facts(jnap: jnap)) == ["- Model: EA1", "- output.serialNumber: 1", "- result: OK"])
        let wifi = try #require(GoogleWifiStatusParser.parse(Data(#"{"system":{"modelId":"MISTRAL"},"wan":{"online":true}}"#.utf8)))
        #expect(pairs(DeviceEnrichmentCoordinator.facts(googleWifi: wifi)) == ["- Model ID: MISTRAL", "- wan.online: true"])
        let both = UbiquitiDiscoveryPacket.decode(Data([2, 0, 0, 0, 0x14, 0, 2, 0x55, 0x37, 0x15, 0, 2, 0x41, 0x50]))
        var device = DiscoveredDevice(hostname: "192.0.2.40", ipAddress: "192.0.2.40")
        device.facts = DeviceEnrichmentCoordinator.facts(ubiquiti: try #require(both))
        #expect(device.recognitionEvidence.values[.productName] == ["U7", "AP"])
    }

    @Test func aRefusalAndABrokenReplyAreShown() throws {
        let url = try #require(URL(string: "http://192.0.2.40/JNAP/"))
        let refused = LANReply(url: url, data: Data(#"{"result":"_ErrorUnauthorized"}"#.utf8), status: 200, headers: [], incomplete: nil)
        let facts = DeviceEnrichmentCoordinator.enrichments(router: nil, replies: [refused]).flatMap(\.facts)
        #expect(pairs(facts) == ["80 Status /JNAP/: 200", "80 Body /JNAP/: {\"result\":\"_ErrorUnauthorized\"}", "80 Result: _ErrorUnauthorized"])
        #expect(facts.last?.source == .portBanner)
        let cut = LANReply(url: url, data: Data(#"{"result":"OK","output":{"mo"#.utf8), status: 200, headers: [], incomplete: "Cut at 256 KB")
        #expect(pairs(DeviceEnrichmentCoordinator.enrichments(router: nil, replies: [cut]).flatMap(\.facts)).contains("80 Body /JNAP/: {\"result\":\"OK\",\"output\":{\"mo"))
    }
}
