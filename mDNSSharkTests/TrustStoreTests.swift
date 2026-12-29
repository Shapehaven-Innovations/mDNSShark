import CryptoKit
import Foundation
import Security
import Testing
@testable import mDNSShark

@MainActor
@Suite("Certificates approved by hand")
struct TrustStoreTests {
    private let file = FileManager.default.temporaryDirectory.appendingPathComponent("TrustStoreTests-\(UUID().uuidString)/trust.json")
    private let hash = String(repeating: "ab", count: 32)

    @Test func approveThenApprovalRoundTripsThroughDisk() throws {
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        #expect(TrustStore(fileURL: file).approve(host: "192.168.1.20", port: 443, sha256: hash.uppercased()))
        let store = TrustStore(fileURL: file)
        #expect(store.approval(host: "192.168.1.20", port: 443) == hash)
        #expect(store.snapshot()("192.168.1.20", 443) == hash)
        #expect(!store.hasUnsavedChanges)
        let folder = try file.deletingLastPathComponent().resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(folder.isExcludedFromBackup == true)
        #expect(RequestFiles.writeOptions == [.atomic, .completeFileProtection])
    }

    @Test func revokeRemoves() {
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let store = TrustStore(fileURL: file)
        store.approve(host: "nas.local", port: 443, sha256: hash)
        store.revoke(host: "NAS.local", port: 443)
        #expect(store.approval(host: "nas.local", port: 443) == nil)
        #expect(TrustStore(fileURL: file).approvals.isEmpty)
    }

    @Test func keyIncludesPort() {
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let store = TrustStore(fileURL: file)
        store.approve(host: "192.168.1.20", port: 443, sha256: hash)
        #expect(store.approval(host: "192.168.1.20", port: 8443) == nil)
        #expect(store.approval(host: "192.168.1.21", port: 443) == nil)
        store.approve(host: "[FE80::1]", port: 443, sha256: hash)
        #expect(store.approvals.keys.sorted() == ["192.168.1.20:443", "[fe80::1]:443"])
    }

    @Test func publicHostIsNeverApprovedEvenFromTheFile() throws {
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        try RequestFiles.update(file, initial: [:]) { $0 = ["example.com:443": hash, "8.8.8.8:443": hash] }
        let store = TrustStore(fileURL: file)
        #expect(store.approval(host: "example.com", port: 443) == nil)
        #expect(store.snapshot()("8.8.8.8", 443) == nil)
        #expect(!store.approve(host: "example.com", port: 443, sha256: hash))
        #expect(!store.approve(host: "134744072", port: 443, sha256: hash))
        #expect(!store.approve(host: "192.168.1.1", port: 443, sha256: "abc"))
    }

    @Test func corruptFileLoadsEmpty() throws {
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        try RequestFiles.update(file, initial: "") { $0 = "not a dictionary" }
        let store = TrustStore(fileURL: file)
        #expect(store.approvals.isEmpty)
        // The damaged file is kept beside the new one.
        store.approve(host: "nas.local", port: 443, sha256: hash)
        #expect(TrustStore(fileURL: file).approvals.count == 1)
        #expect(try String(contentsOf: RequestFiles.damagedCopy(of: file), encoding: .utf8) == "\"not a dictionary\"")
    }

    /// Without read permission the file behaves as it does while the phone is locked.
    private func setReadable(_ readable: Bool) throws {
        try FileManager.default.setAttributes([.posixPermissions: readable ? 0o600 : 0], ofItemAtPath: file.path)
    }

    @Test func unreadableFileIsNeverOverwrittenAndChangesMergeLater() throws {
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        let first = TrustStore(fileURL: file)
        for host in ["a.local", "b.local"] { first.approve(host: host, port: 443, sha256: hash) }
        try setReadable(false)
        guard case .unreadable = RequestFiles.read([String: String].self, from: file) else {
            Issue.record("The file should be unreadable")
            return
        }
        let store = TrustStore(fileURL: file)
        store.approve(host: "c.local", port: 443, sha256: hash)
        store.revoke(host: "a.local", port: 443)
        store.load()
        store.retryPendingWrite()
        #expect(store.hasUnsavedChanges)
        #expect(store.approval(host: "c.local", port: 443) == hash)
        try setReadable(true)
        #expect(TrustStore(fileURL: file).approvals.keys.sorted() == ["a.local:443", "b.local:443"])
        store.load()
        #expect(store.approvals.keys.sorted() == ["b.local:443", "c.local:443"])
        #expect(store.hasUnsavedChanges)
        store.retryPendingWrite()
        #expect(!store.hasUnsavedChanges)
        #expect(TrustStore(fileURL: file).approvals.keys.sorted() == ["b.local:443", "c.local:443"])
    }

    @Test func retryLoadsAFileThatWasUnreadableAtFirst() throws {
        defer { try? FileManager.default.removeItem(at: file.deletingLastPathComponent()) }
        TrustStore(fileURL: file).approve(host: "a.local", port: 443, sha256: hash)
        try setReadable(false)
        let store = TrustStore(fileURL: file)
        #expect(store.approvals.isEmpty)
        try setReadable(true)
        store.retryPendingWrite()
        #expect(store.approval(host: "a.local", port: 443) == hash)
    }

    @Test func failedWriteIsRetried() throws {
        let folder = file.deletingLastPathComponent()
        defer { try? FileManager.default.removeItem(at: folder) }
        // A file where the folder should be makes the write fail.
        try Data().write(to: folder)
        let store = TrustStore(fileURL: file)
        store.approve(host: "nas.local", port: 443, sha256: hash)
        #expect(store.hasUnsavedChanges)
        #expect(store.approval(host: "nas.local", port: 443) == hash)
        try FileManager.default.removeItem(at: folder)
        store.retryPendingWrite()
        #expect(!store.hasUnsavedChanges)
        #expect(TrustStore(fileURL: file).approval(host: "nas.local", port: 443) == hash)
    }

    @Test func sha256OfKnownDERMatchesCryptoKit() throws {
        let attributes: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
        let key = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let der = try X509CertBuilder.buildSelfSignedCA(cn: "router.example", privateKey: key)
        let certificate = try #require(SecCertificateCreateWithData(nil, der as CFData))
        var trust: SecTrust?
        #expect(SecTrustCreateWithCertificates(certificate, SecPolicyCreateBasicX509(), &trust) == errSecSuccess)
        #expect(TrustStore.sha256(of: try #require(trust)) == SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined())
    }
}
