import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@Suite("Recognized systems on a device")
struct DeviceRecognitionTests {
    private func device(maker: String? = nil, os: String? = nil, services: [BonjourService] = [], facts: [DeviceFact?] = []) -> DiscoveredDevice {
        var d = DiscoveredDevice(hostname: "192.168.8.30", ipAddress: "192.168.8.30", manufacturer: maker, inferredOS: os, bonjourServices: services)
        d.facts = facts.compactMap { $0 }
        return d
    }
    private func fact(_ label: String, _ value: String, port: Int? = 22) -> DeviceFact? { DeviceFact(label: label, value: value, source: .portBanner, port: port) }
    private func airplay(_ txt: [String: String]) -> BonjourService { BonjourService(serviceType: "_airplay._tcp", serviceName: "Den", port: 7000, txtRecords: txt) }
    private let debian = "SSH-2.0-OpenSSH_10.0p1 Debian-7+deb13u4"

    @Test("the SSH line names the distribution over the banner's family guess, and says where it came from")
    func debianLine() {
        let d = device(os: "Linux (likely)", facts: [fact("Banner", debian)])
        #expect(d.displayInferredOS == "Debian 13" && d.systemReason == "From the SSH line it sent")
        // SSH moved to another port still says so itself; other text about Debian is no SSH line.
        #expect(device(os: "Linux (likely)", facts: [fact("Banner", debian, port: 2222)]).displayInferredOS == "Debian 13")
        let other = device(os: "Linux (likely)", facts: [fact("Banner", "220 den ESMTP " + debian, port: 25)])
        #expect(other.displayInferredOS == "Linux (likely)" && other.systemReason == nil)
        #expect(device(os: "RouterOS (MikroTik, Linux-based, likely)", facts: [fact("Server", "RouterOS/7.1UPnP/1.0 MikroTik UPnP/1.0", port: 80)]).displayInferredOS == "RouterOS 7.1")
    }

    @Test("this phone's own system stays what iOS reports")
    func ownPhone() {
        var d = device(facts: [fact("Banner", debian)])
        d.applyOwnPhoneFacts(model: "iPhone", os: "iOS 17.5")
        #expect(d.displayInferredOS == "iOS 17.5" && d.systemReason == nil)
    }

    @Test("a product that named itself in its own protocol is not renamed after the distribution under it", arguments: ["UniFi (UDM)", "UniFi OS", "ASUS (RT-AX88U)"])
    func productStays(os: String) {
        let d = device(os: os, facts: [fact("Banner", debian)])
        #expect(d.displayInferredOS == os && d.systemReason == nil)
    }

    @Test("a product known by its certificate or header is not renamed after the system under it")
    func productOverSystem() {
        var firewall = device(os: "Linux/Unix-like (likely)", facts: [fact("Banner", "SSH-2.0-OpenSSH_9.9 FreeBSD-20250801")])
        #expect(firewall.displayInferredOS == "FreeBSD")
        firewall.certificatesByPort = [443: TLSCertificateSummary(subjectCN: "pfSense-58fb5b0b06777", sha256: "aa", isSelfSigned: true)]
        #expect(firewall.displayInferredOS == "pfSense (likely)" && firewall.systemReason == "From the name in its certificate")
        // The older rules read this header.
        var router = device(facts: [fact("Banner", debian)])
        router.ssdpServer = "OpenWRT/19.07 UPnP/1.1 MiniUPnPd/2.2.0"
        #expect(router.displayInferredOS == "OpenWrt 19.07" && router.systemReason == nil)
    }

    @Test func aCertificateNamesItsMakerAndIssuer() throws {
        var camera = device(facts: [])
        var certificate = try #require(X509Summary.make(der: CertificateFixture.rsa1024))
        certificate.chain = [TLSCertificateSummary(issuerCN: "Acme Root", sha256: "bb", isSelfSigned: false, issuer: [.init(label: "Common name", value: "Acme Root")])]
        camera.certificatesByPort = [443: certificate]
        let evidence = camera.recognitionEvidence.values
        #expect(evidence[.certificateOrganization] == ["Acme Cameras Ltd", "NVR"] && evidence[.certificateIssuer] == ["Acme Trust", "Acme Device CA", "Acme Root"])
        #expect(evidence[.certificateSubject] == ["nvr.example"])
    }

    @Test("a version the device states beats one worked out from the AirPlay version")
    func statedAppleVersion() {
        let model = ["model": "AppleTV14,1", "srcvers": "925.5.1"]
        let stated = device(maker: "Apple", os: "Apple", services: [airplay(model.merging(["osvers": "26.2"]) { $1 })])
        #expect(stated.displayInferredOS == "tvOS 26.2" && stated.systemReason == nil)
        #expect(device(maker: "Apple", os: "Apple", services: [airplay(model)]).displayInferredOS == "tvOS 26 (likely)")
        let mac = device(maker: "Apple", os: "Apple", services: [airplay(["model": "Mac14,2", "srcvers": "860.7.1"])])
        #expect(mac.displayInferredOS == "macOS 15 (likely)" && mac.systemReason == "Worked out from the AirPlay version it sent, 860.7.1")
    }

    @Test("webOS beats the Linux library in the same device's headers, and keeps the fuller name when the TV gives it")
    func webOS() {
        var tv = device(facts: [fact("Server", "WebOS", port: 3000)])
        tv.ssdpServer = "Linux/5.4.1, UPnP/1.0"
        #expect(tv.displayInferredOS == "webOS (likely)" && tv.systemReason != nil)
        tv.facts += [fact("Name", "[LG] webOS TV X", port: nil)].compactMap { $0 }
        #expect(tv.displayInferredOS == "webOS (LG, Linux-based, likely)" && tv.systemReason == nil)
    }

    @Test("no evidence gives no system and no reason")
    func nothing() {
        let d = device()
        #expect(d.displayInferredOS == nil && d.systemReason == nil && d.recognition == Recognition())
        // The older rules answer without a reason.
        #expect(device(maker: "Apple", os: "Apple", services: [airplay(["model": "Mac14,2"])]).systemReason == nil)
    }

    @Test("a Samba server posing as a Mac is no Mac", arguments: ["Xserve", "Mac14,2"])
    func sambaPosesAsAMac(model: String) {
        let info = BonjourService(serviceType: "_device-info._tcp", serviceName: "nas", port: 0, txtRecords: ["model": model])
        let smb = BonjourService(serviceType: "_smb._tcp", serviceName: "nas", port: 445)
        let d = device(services: [info, smb], facts: [fact("Banner", "SSH-2.0-OpenSSH_9.6")])
        #expect(d.displayInferredOS == nil && d.recognition == Recognition())
    }

    @Test("an Apple TV without a readable Apple MAC is still known by its model")
    @MainActor func appleTVWithoutAMAC() {
        let row = NetworkScanner.Device(serviceName: "Den", serviceDomain: "local.", serviceType: "_airplay._tcp")
        row.resolvedIPAddress = "192.168.8.52"
        row.txtRecords = ["model": "AppleTV14,1", "osvers": "26.2"]
        let devices = NetworkScanViewModel(probe: { _, _ in }).merge(raw: [row])
        #expect(devices.first?.deviceType == .tv && devices.first?.displayInferredOS == "tvOS 26.2")
    }

    @Test("each received value lands in its evidence field")
    func evidenceFields() {
        var d = device(maker: "Acme", services: [BonjourService(serviceType: "_http._tcp.", serviceName: "Web", port: 80, txtRecords: ["path": "/"])],
                       facts: [fact("Banner", debian), fact("Server", "nginx", port: 80), fact("Title", "Login", port: 80), fact("Realm", "Admin", port: 80),
                               fact("Name", "Den", port: nil), fact("Model", "X1", port: nil), fact("Device type", "urn:x", port: nil)])
        d.ssdpServer = "Linux/5"
        d.routerName = "den.lan"
        d.chipMaker = "Espressif Inc."
        d.openPorts = [80]
        d.sweepOpenPorts = [22, 80]
        d.certificatesByPort = [443: TLSCertificateSummary(subjectCN: "den", sha256: "aa", isSelfSigned: true)]
        #expect(d.recognitionEvidence.values == [
            .service: ["_http._tcp"], .instance: ["Web"], .serverHeader: ["Linux/5", "nginx"], .title: ["Login"], .realm: ["Admin"], .certificateSubject: ["den"],
            .sshBanner: [debian], .upnpType: ["urn:x"], .productName: ["Den", "X1"], .hostName: ["den.lan"], .manufacturer: ["Acme", "Espressif Inc."], .openPort: ["22", "80"]
        ])
        #expect(d.recognitionEvidence.txt == ["_http._tcp": [["path": "/"]]])
    }

    @Test("a label the device chose gives no evidence and no system, and stays in the facts")
    func deviceChosenLabels() {
        let chosen = ["Server", "Name", DeviceFact.loginPage, "Title"].compactMap {
            DeviceFact(label: $0, value: "RouterOS/7.1 webOS TV", source: .portBanner, port: 80, part: .header, isDeviceLabel: true)
        }
        let plain = device(facts: [fact("Banner", debian)])
        var labelled = plain
        labelled.facts += chosen
        #expect(labelled.recognitionEvidence == plain.recognitionEvidence && labelled.displayInferredOS == plain.displayInferredOS && labelled.deviceType == plain.deviceType)
        #expect(labelled.facts.map(\.label) == ["Banner", "Server", "Name", "Login page", "Title"])
    }

    @Test("cookie names, every realm, the generator, headings and X-Powered-By are evidence")
    func webEvidence() {
        let device = device(facts: [fact("Set-Cookie", "SESSID_NAS=abc; Path=/"), fact("WWW-Authenticate", "Basic realm=\"A\", Digest realm=\"B\""),
                                    fact("X-Powered-By", "PHP/7.4"), fact("Generator", "Acme 3"), fact("Heading", "Model X200")])
        var expected = self.device(facts: []).recognitionEvidence
        expected.add(.cookieName, "SESSID_NAS")
        expected.add(.realm, "A")
        expected.add(.realm, "B")
        expected.add(.poweredBy, "PHP/7.4")
        expected.add(.generator, "Acme 3")
        expected.add(.heading, "Model X200")
        #expect(device.recognitionEvidence == expected)
    }
}
