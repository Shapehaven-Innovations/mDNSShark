import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@Suite("Wording of received details")
struct ReceivedDetailsTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func certificate(from: TimeInterval = -100, to: TimeInterval = 100, verified: Bool?) -> TLSCertificateSummary {
        TLSCertificateSummary(issuerCN: "192.168.1.1", notBefore: now.addingTimeInterval(from), notAfter: now.addingTimeInterval(to),
                              sha256: "aa", isSelfSigned: true, verifiedBySystem: verified)
    }

    private func fact(_ label: String, _ value: String = "v", port: Int? = 80, source: EnrichmentSource = .portBanner, origin: String? = nil, device: Bool = false) -> DeviceFact? {
        DeviceFact(label: label, value: value, source: source, port: port, origin: origin, isDeviceLabel: device)
    }
    private func groups(_ facts: [DeviceFact?]) -> [ReceivedDetails.Group<DeviceFact>] { ReceivedDetails.groups(facts.compactMap { $0 }) }
    private func extras(_ count: Int) -> [DeviceFact?] { (0..<count).map { fact("X-\($0)", device: true) } }

    @Test func portsComeFirstInOrderAndEachSourceHasItsGroup() {
        let upnp = fact("Model", "R7000", port: nil, source: .ssdpDescription)
        #expect(groups([upnp, fact("Status", port: 443), fact("Server"), fact("Title")]).map(\.title) == ["Port 80", "Port 443", "UPnP"])
        let two = groups([fact("Name", "Office TV", port: nil, source: .ssdpDescription, origin: "port 49152"),
                          fact("Name", "Media", port: nil, source: .ssdpDescription, origin: "port 8200")])
        #expect(two.map(\.title) == ["UPnP, port 49152", "UPnP, port 8200"] && Set(two.map(\.id)).count == 2)
    }

    @Test func theRestIsCountedInTheFold() throws {
        let main = [fact("Status"), fact("Server"), fact("Title")]
        let group = try #require(groups(main + extras(14)).first)
        #expect(group.main.map(\.label) == ["Status", "Server", "Title"] && group.moreTitle == "Port 80: 14 more")
        let cut = try #require(groups(main + extras(13) + [fact("Page text", String(repeating: "a", count: 5_000))]).first)
        #expect(cut.moreTitle == "Port 80: 14 more, 1 cut")
        // One extra value takes no more room than its fold.
        let one = try #require(groups(main + extras(1)).first)
        #expect(one.more.isEmpty && one.main.count == 4)
    }

    @Test func everyValueIsInExactlyOnePlace() {
        let facts = ([fact("Title"), fact("Server", String(repeating: "a", count: 600)), fact("Name", port: nil, source: .ssdpDescription)] + extras(20)
            + (0..<5).map { fact("Field \($0)", port: nil, source: .ubiquitiDiscovery) }).compactMap { $0 }
        let shown = ReceivedDetails.groups(facts).flatMap { $0.main + $0.more }
        #expect(shown.count == facts.count && Set(shown) == Set(facts))
    }

    @Test func aLongMainValueLeadsTheFold() throws {
        let short = String(repeating: "a", count: 512), long = short + "a"
        #expect(try #require(groups(extras(3) + [fact("Title", short)]).first).main.map(\.label) == ["Title"])
        let folded = try #require(groups([fact("Status")] + extras(3) + [fact("Title", long)]).first)
        #expect(folded.main.map(\.label) == ["Status"] && folded.more.first?.label == "Title")
        #expect(try #require(groups([fact("Status"), fact("Title", device: true)] + extras(3)).first).more.first?.isDeviceLabel == true)
    }

    @Test func aGroupWithoutAMainValueShowsItsFirstThree() throws {
        let group = try #require(groups([fact("X-long", String(repeating: "a", count: 600), device: true)] + extras(9)).first)
        #expect(group.main.map(\.label) == ["X-0", "X-1", "X-2"] && group.more.map(\.label).first == "X-long" && group.more.count == 7)
    }

    @Test func verificationSaysWhy() {
        #expect(ReceivedDetails.verification(certificate(verified: true), now: now) == "iOS trusts the issuer of this certificate.")
        #expect(ReceivedDetails.verification(certificate(verified: false), now: now) == "Not verified by iOS: self-signed or unknown issuer.")
        #expect(ReceivedDetails.verification(certificate(to: -50, verified: false), now: now) == "Not verified by iOS: the certificate has expired.")
        #expect(ReceivedDetails.verification(certificate(from: 50, verified: false), now: now) == "Not verified by iOS: the certificate is not valid yet.")
        #expect(ReceivedDetails.verification(certificate(verified: nil), now: now) == nil)
        #expect(ReceivedDetails.issuer(certificate(verified: nil)) == "192.168.1.1 (self-signed)")
    }

    @Test func aHostThatWasNotProbedIsNotCalledSilent() {
        var device = DiscoveredDevice(hostname: "a", ipAddress: "192.168.1.20", probesSettled: true)
        #expect(ReceivedDetails.wasProbed(device))
        device.probeRefused = true
        #expect(!ReceivedDetails.wasProbed(device))
        device.probeRefused = false
        device.isOnLocalSubnet = false
        #expect(ReceivedDetails.wasProbed(device))
    }

    @Test func longWordsWrapWithoutChangingTheValue() {
        #expect("a short one".wrappingWithoutHyphens(longerThan: 5) == "a short one")
        #expect("one\ntwo\n".wrappingWithoutHyphens(longerThan: 5) == "one\ntwo\n")
        let shown = "id  3f9a51c0".wrappingWithoutHyphens(longerThan: 5)
        #expect(shown != "id  3f9a51c0")
        #expect(shown.replacingOccurrences(of: "\u{200B}", with: "") == "id  3f9a51c0")
    }

    @Test func aLongNameListIsCutUntilOpened() {
        let names = (0..<25).map { "host\($0).example" }
        #expect(CertificateNames.shown(names, expanded: false) == Array(names.prefix(20)))
        #expect(CertificateNames.shown(names, expanded: true) == names)
        #expect(CertificateNames.shown(["a"], expanded: false) == ["a"])
    }

    @Test func receivedValuesLoseControlAndDirectionCharacters() {
        #expect("a\u{202E}b\u{2066}c\u{200F}\u{0}\u{1B}[31m\r\nd\te".removingControls == "abc[31m d e")
        #expect("caf\u{E9} \u{65E5}\u{672C} \u{1F5A8}".removingControls == "caf\u{E9} \u{65E5}\u{672C} \u{1F5A8}")
        #expect(DeviceFact(label: "Title", value: "\u{202E}gnp.exe", source: .portBanner, port: 80)?.value == "gnp.exe")
        #expect(DeviceFact(label: "Title", value: "\u{202E}\u{0}", source: .portBanner, port: 80) == nil)
    }

    @Test func theRestOfACertificateIsBehindTheFold() throws {
        var device = try #require(X509Summary.make(der: CertificateFixture.rsa1024))
        device.chain = [TLSCertificateSummary(subjectCN: "Acme Device CA", issuerCN: "Acme Root", sha256: "bb", isSelfSigned: false)]
        #expect(ReceivedDetails.named("Organization", in: device) == "Acme Cameras Ltd" && ReceivedDetails.named("Unit", in: device) == "NVR")
        let rows = ReceivedDetails.more(device)
        #expect(rows.map(\.label) == ["Serial", "Key", "Signature", "Country", "1.3.6.1.4.1.99999.1", "Issuer: Organization", "Extensions"] && rows.first?.value == "0a1b2c")
        #expect(ReceivedDetails.more(TLSCertificateSummary(sha256: "aa", isSelfSigned: true)).isEmpty)
        device.serial = ""
        #expect(ReceivedDetails.more(device).first?.value == "(empty)")
    }
}
