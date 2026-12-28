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
        #expect(pairs(DeviceEnrichmentCoordinator.facts(jnap: jnap)) == ["- Vendor: Linksys", "- Model: EA7500", "- Firmware: 1.1.10.191"])
        #expect(DeviceEnrichmentCoordinator.facts(ports: [ScannedPort(port: 80, banner: nil)]).facts.isEmpty)
    }
}
