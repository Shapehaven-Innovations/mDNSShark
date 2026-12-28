import Testing
import Foundation
import Security
@testable import mDNSShark

// Simulator only: these tests replace the real CA items, so on a phone they would remove the owner's trusted certificate.
#if targetEnvironment(simulator)
@Suite("Keychain access class and its one-time migration", .serialized)
struct KeychainStoreTests {
    private let newClass = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly as String
    /// What iOS gives an item saved without a class: keys are readable only while unlocked, certificates always.
    private let oldKeyClass = kSecAttrAccessibleWhenUnlocked as String
    private let oldCertClass = "dk"
    // The literal names 1.15 stored, so renaming one in the app fails here.
    private let caCertQuery: [String: Any] = [kSecClass as String: kSecClassCertificate, kSecAttrLabel as String: "mDNSShark.caCert"]
    private let caKeyQuery: [String: Any] = [kSecClass as String: kSecClassKey, kSecAttrLabel as String: "mDNSShark.caKey"]

    /// The host app runs its own migration at launch; waiting for it keeps the two apart.
    init() async throws {
        for _ in 0..<500 where !UserDefaults.standard.bool(forKey: KeychainStore.migrationFlag) {
            try await Task.sleep(for: .milliseconds(10))
        }
        clean()
    }

    private func clean() {
        KeychainStore.deleteCAItems()
        KeychainStore.deleteAllLeafItems(domains: ["a.test", "b.test"])
    }

    private func freshDefaults() -> UserDefaults { UserDefaults(suiteName: "KeychainStoreTests.\(UUID().uuidString)")! }

    private func makeCA() throws -> (key: SecKey, cert: SecCertificate) {
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits as String: 256]
        let key = try #require(SecKeyCreateRandomKey(attrs as CFDictionary, nil))
        let der = try X509CertBuilder.buildSelfSignedCA(cn: "Test CA", privateKey: key)
        return (key, try #require(SecCertificateCreateWithData(nil, der as CFData)))
    }

    /// Saves an item the way 1.15 did: no access class, so iOS picks its default.
    private func addLegacy(_ query: [String: Any], value: Any) throws {
        var attrs = query
        attrs[kSecValueRef as String] = value
        attrs[kSecAttrAccessGroup as String] = KeychainStore.accessGroup
        try #require(SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess)
    }

    private func leafKeyQuery(_ domain: String) -> [String: Any] {
        [kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: Data("mdns.leaf.\(domain)".utf8)]
    }

    private func leafCertQuery(_ domain: String) -> [String: Any] {
        [kSecClass as String: kSecClassCertificate, kSecAttrLabel as String: "mdns.leaf.\(domain)"]
    }

    private func accessClass(_ query: [String: Any]) -> String? {
        var query = query
        query[kSecAttrAccessGroup as String] = KeychainStore.accessGroup
        query[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return (result as? [String: Any])?[kSecAttrAccessible as String] as? String
    }

    private func loadedCertDER() -> Data? { KeychainStore.loadCACert().map { SecCertificateCopyData($0) as Data } }

    /// The stored private key signs, and the certificate's public key accepts the signature.
    private func storedPairWorks() throws -> Bool {
        let key = try #require(KeychainStore.loadCAKey())
        let publicKey = try #require(KeychainStore.loadCACert().flatMap(SecCertificateCopyKey))
        let message = Data("message".utf8) as CFData
        let signature = try #require(SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message, nil))
        return SecKeyVerifySignature(publicKey, .ecdsaSignatureMessageX962SHA256, message, signature, nil)
    }

    @Test func newItemsAreAfterFirstUnlockThisDeviceOnly() throws {
        defer { clean() }
        let ca = try makeCA()
        try KeychainStore.saveCACert(ca.cert)
        try KeychainStore.saveCAKey(ca.key)
        #expect(accessClass(caCertQuery) == newClass)
        #expect(accessClass(caKeyQuery) == newClass)
        KeychainStore.deleteCAItems()
        try KeychainStore.saveLeafKey(ca.key, domain: "a.test")
        try KeychainStore.saveLeafCert(ca.cert, domain: "a.test")
        #expect(accessClass(leafKeyQuery("a.test")) == newClass)
        #expect(accessClass(leafCertQuery("a.test")) == newClass)
    }

    @Test func migrationUpgradesWhenUnlockedItemsAndKeepsTheSameCertificate() throws {
        defer { clean() }
        let ca = try makeCA(), defaults = freshDefaults()
        try addLegacy(caCertQuery, value: ca.cert)
        try addLegacy(caKeyQuery, value: ca.key)
        #expect(accessClass(caCertQuery) == oldCertClass)
        #expect(accessClass(caKeyQuery) == oldKeyClass)

        KeychainStore.migrateAccessClassIfNeeded(defaults: defaults)

        #expect(accessClass(caCertQuery) == newClass)
        #expect(accessClass(caKeyQuery) == newClass)
        #expect(loadedCertDER() == SecCertificateCopyData(ca.cert) as Data)
        #expect(try storedPairWorks())
        #expect(defaults.bool(forKey: KeychainStore.migrationFlag))
    }

    @Test func migrationIsIdempotentAndSkipsWhenFlagSet() throws {
        defer { clean() }
        let ca = try makeCA(), defaults = freshDefaults()
        try addLegacy(caCertQuery, value: ca.cert)
        try addLegacy(caKeyQuery, value: ca.key)
        KeychainStore.migrateAccessClassIfNeeded(defaults: defaults)

        var updates = 0
        let counting: (CFDictionary, CFDictionary) -> OSStatus = { updates += 1; return SecItemUpdate($0, $1) }
        KeychainStore.migrateAccessClassIfNeeded(defaults: defaults, update: counting)
        #expect(updates == 0)
        // Without the flag, items already on the new class need no update either.
        KeychainStore.migrateAccessClassIfNeeded(defaults: freshDefaults(), update: counting)
        #expect(updates == 0)
        #expect(try storedPairWorks())
    }

    @Test func migrationLeavesItemsAloneWhenUpdateFails() throws {
        defer { clean() }
        let ca = try makeCA(), defaults = freshDefaults()
        try addLegacy(caCertQuery, value: ca.cert)
        try addLegacy(caKeyQuery, value: ca.key)

        KeychainStore.migrateAccessClassIfNeeded(defaults: defaults, update: { _, _ in errSecInteractionNotAllowed })

        #expect(accessClass(caCertQuery) == oldCertClass)
        #expect(accessClass(caKeyQuery) == oldKeyClass)
        #expect(loadedCertDER() == SecCertificateCopyData(ca.cert) as Data)
        #expect(try storedPairWorks())
        #expect(!defaults.bool(forKey: KeychainStore.migrationFlag))
    }

    @Test("a failure on the key after the certificate moved leaves a working pair, and the next run finishes")
    func migrationResumesAfterAPartialFailure() throws {
        defer { clean() }
        let ca = try makeCA(), defaults = freshDefaults()
        try addLegacy(caCertQuery, value: ca.cert)
        try addLegacy(caKeyQuery, value: ca.key)

        var calls = 0
        KeychainStore.migrateAccessClassIfNeeded(defaults: defaults, update: {
            calls += 1
            return calls == 1 ? SecItemUpdate($0, $1) : errSecInteractionNotAllowed
        })
        #expect(accessClass(caCertQuery) == newClass)
        #expect(accessClass(caKeyQuery) == oldKeyClass)
        #expect(try storedPairWorks())
        #expect(!defaults.bool(forKey: KeychainStore.migrationFlag))

        KeychainStore.migrateAccessClassIfNeeded(defaults: defaults)
        #expect(accessClass(caKeyQuery) == newClass)
        #expect(try storedPairWorks())
        #expect(defaults.bool(forKey: KeychainStore.migrationFlag))
    }

    @Test func migrationDeletesOldLeafItemsAndKeepsNewOnesAndTheCA() throws {
        defer { clean() }
        let ca = try makeCA(), oldLeaf = try makeCA(), newLeaf = try makeCA(), defaults = freshDefaults()
        try addLegacy(caCertQuery, value: ca.cert)
        try addLegacy(caKeyQuery, value: ca.key)
        try addLegacy(leafKeyQuery("a.test"), value: oldLeaf.key)
        try addLegacy(leafCertQuery("a.test"), value: oldLeaf.cert)
        try KeychainStore.saveLeafKey(newLeaf.key, domain: "b.test")
        try KeychainStore.saveLeafCert(newLeaf.cert, domain: "b.test")

        KeychainStore.migrateAccessClassIfNeeded(defaults: defaults)

        #expect(accessClass(leafKeyQuery("a.test")) == nil)
        #expect(accessClass(leafCertQuery("a.test")) == nil)
        #expect(accessClass(leafKeyQuery("b.test")) == newClass)
        #expect(accessClass(leafCertQuery("b.test")) == newClass)
        #expect(try storedPairWorks())
    }
}
#endif
