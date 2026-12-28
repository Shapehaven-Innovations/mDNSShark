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

    @Test func portValuesComeFirstInPortOrder() {
        let facts = [DeviceFact(label: "Model", value: "R7000", source: .ssdpDescription),
                     DeviceFact(label: "Status", value: "401", source: .portBanner, port: 443),
                     DeviceFact(label: "Server", value: "nginx", source: .portBanner, port: 80),
                     DeviceFact(label: "Title", value: "Login", source: .portBanner, port: 80)].compactMap { $0 }
        #expect(ReceivedDetails.ordered(facts).map(ReceivedDetails.label) == ["Port 80 Server", "Port 80 Title", "Port 443 Status", "UPnP Model"])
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
        #expect(!ReceivedDetails.wasProbed(device))
    }

    @Test func longWordsWrapWithoutChangingTheValue() {
        #expect("a short one".wrappingWithoutHyphens(longerThan: 5) == "a short one")
        let shown = "id  3f9a51c0".wrappingWithoutHyphens(longerThan: 5)
        #expect(shown != "id  3f9a51c0")
        #expect(shown.replacingOccurrences(of: "\u{200B}", with: "") == "id  3f9a51c0")
    }
}
