import Testing
import Foundation
import Security
import CryptoKit
import DeviceFingerprint
@testable import mDNSShark

@Suite("Certificate summary")
struct X509SummaryTests {
    private func makeKey() throws -> SecKey {
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
        return try #require(SecKeyCreateRandomKey(attrs as CFDictionary, nil))
    }

    private func makeLeaf(_ domain: String) throws -> Data {
        let caKey = try makeKey(), leafKey = try makeKey()
        let ca = try X509CertBuilder.buildSelfSignedCA(cn: "Example CA", privateKey: caKey)
        let issuer = try #require(X509CertBuilder.subjectName(fromCertificateDER: ca))
        return try X509CertBuilder.buildLeafCert(domain: domain, leafPublicKey: try #require(SecKeyCopyPublicKey(leafKey)),
                                                 caPrivateKey: caKey, issuer: issuer)
    }

    @Test func selfSignedCAReadsCNDatesAndSelfSignedFlag() throws {
        let summary = try #require(X509Summary.make(der: try X509CertBuilder.buildSelfSignedCA(cn: "router.example", privateKey: makeKey())))
        #expect(summary.subjectCN == "router.example")
        #expect(summary.issuerCN == "router.example")
        #expect(summary.isSelfSigned)
        #expect(summary.sans.isEmpty)
        #expect(summary.verifiedBySystem == nil)
        let expected = try #require(Calendar.current.date(byAdding: .day, value: 1095, to: Date()))
        #expect(abs(try #require(summary.notAfter).timeIntervalSince(expected)) < 60)
        #expect(abs(try #require(summary.notBefore).timeIntervalSinceNow) < 60)
    }

    @Test func leafReadsIssuerCNAndNames() throws {
        let summary = try #require(X509Summary.make(der: try makeLeaf("nas.example"), verifiedBySystem: false))
        #expect(summary.subjectCN == "nas.example")
        #expect(summary.issuerCN == "Example CA")
        #expect(summary.sans == ["nas.example"])
        #expect(!summary.isSelfSigned)
        #expect(summary.verifiedBySystem == false)
        #expect(X509Summary.make(der: try makeLeaf("192.168.1.20"))?.sans == ["192.168.1.20"])
    }

    @Test func sha256IsOverTheWholeCertificate() throws {
        let der = try makeLeaf("nas.example")
        #expect(X509Summary.make(der: der)?.sha256 == SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined())
    }

    @Test func garbageAndTruncatedBytesNeverCrash() throws {
        #expect(X509Summary.make(der: Data((0..<16).map { _ in UInt8.random(in: 0...255) })) == nil)
        #expect(X509Summary.make(der: Data()) == nil)
        #expect(X509Summary.make(der: Data([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF])) == nil)
        let der = try makeLeaf("nas.example")
        for length in 0..<der.count { #expect(X509Summary.make(der: der.prefix(length)) == nil) }
        // Any single wrong byte may change fields but must not trap.
        for index in der.indices {
            var bad = der
            bad[index] = 0xFF
            _ = X509Summary.make(der: bad)
        }
    }
}
