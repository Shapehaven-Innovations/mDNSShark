// mDNSShark/Shared/KeychainStore.swift
// Add to both mDNSShark and PacketTunnel targets via Xcode Target Membership.
import Security
import Foundation
import os

enum KeychainStore {
    static let accessGroup = "group.beta.mDNSShark"
    private static let certLabel = "mDNSShark.caCert"
    private static let keyLabel  = "mDNSShark.caKey"
    /// Readable while the phone is locked, once it was unlocked after a restart, so the extension can mint leaves then. `ThisDeviceOnly` keeps the CA key out of backups.
    static let accessClass = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

    // MARK: - CA Certificate

    static func saveCACert(_ cert: SecCertificate) throws {
        deleteCACert()
        let attrs: [String: Any] = [
            kSecClass as String:           kSecClassCertificate,
            kSecValueRef as String:        cert,
            kSecAttrLabel as String:       certLabel,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrAccessible as String: accessClass
        ]
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }

    static func loadCACert() -> SecCertificate? {
        let query: [String: Any] = [
            kSecClass as String:           kSecClassCertificate,
            kSecAttrLabel as String:       certLabel,
            kSecAttrAccessGroup as String: accessGroup,
            kSecReturnRef as String:       true
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        // CF types always bridge to their exact type when kSecReturnRef succeeds
        return (result as! SecCertificate)
    }

    static func deleteCACert() {
        let query: [String: Any] = [
            kSecClass as String:           kSecClassCertificate,
            kSecAttrLabel as String:       certLabel,
            kSecAttrAccessGroup as String: accessGroup
        ]
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - CA Private Key

    static func saveCAKey(_ key: SecKey) throws {
        deleteCAKey()
        let attrs: [String: Any] = [
            kSecClass as String:           kSecClassKey,
            kSecValueRef as String:        key,
            kSecAttrLabel as String:       keyLabel,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrAccessible as String: accessClass
        ]
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }

    static func loadCAKey() -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String:           kSecClassKey,
            kSecAttrLabel as String:       keyLabel,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrKeyClass as String:    kSecAttrKeyClassPrivate,
            kSecReturnRef as String:       true
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return (result as! SecKey)
    }

    static func deleteCAKey() {
        let query: [String: Any] = [
            kSecClass as String:           kSecClassKey,
            kSecAttrLabel as String:       keyLabel,
            kSecAttrAccessGroup as String: accessGroup
        ]
        SecItemDelete(query as CFDictionary)
    }

    static func deleteCAItems() { deleteCACert(); deleteCAKey() }

    // MARK: - Leaf cert/key helpers (used by TLSInterceptor for per-domain certs)

    static func saveLeafKey(_ key: SecKey, domain: String) throws {
        let tag = leafTag(domain)
        let attrs: [String: Any] = [
            kSecClass as String:              kSecClassKey,
            kSecValueRef as String:           key,
            kSecAttrApplicationTag as String: tag,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrAccessible as String: accessClass
        ]
        SecItemDelete([
            kSecClass as String:              kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrAccessGroup as String:    accessGroup
        ] as CFDictionary)
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }

    static func saveLeafCert(_ cert: SecCertificate, domain: String) throws {
        let lbl = leafLabel(domain)
        SecItemDelete([
            kSecClass as String:           kSecClassCertificate,
            kSecAttrLabel as String:       lbl,
            kSecAttrAccessGroup as String: accessGroup
        ] as CFDictionary)
        let attrs: [String: Any] = [
            kSecClass as String:           kSecClassCertificate,
            kSecValueRef as String:        cert,
            kSecAttrLabel as String:       lbl,
            kSecAttrAccessGroup as String: accessGroup,
            kSecAttrAccessible as String: accessClass
        ]
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }

    static func loadLeafIdentity(domain: String) -> SecIdentity? {
        // iOS forms a digital identity by matching the private key's
        // kSecAttrApplicationLabel (klbl, = the public-key hash) with the
        // certificate's kSecAttrPublicKeyHash (pkhh). See Apple's "SecItem:
        // Pitfalls and Best Practices" (developer.apple.com/forums/thread/724013)
        // and thread 748892. The reliable way to retrieve that identity on iOS
        // is to query kSecClassIdentity by that same public-key hash.
        //
        // The previous approach (kSecClassIdentity + kSecMatchItemList: [cert])
        // is unreliable on iOS: passing a bare certificate ref in the match list
        // of an identity query does not resolve the paired key and returns
        // errSecItemNotFound even though the identity has been formed correctly.

        // Step 1: load the stored leaf private key by its application tag and read
        // the public-key hash iOS assigned to it (kSecAttrApplicationLabel). This
        // is the exact value iOS uses to correlate the key with the certificate.
        let keyQuery: [String: Any] = [
            kSecClass as String:              kSecClassKey,
            kSecAttrApplicationTag as String: leafTag(domain),
            kSecAttrKeyClass as String:       kSecAttrKeyClassPrivate,
            kSecAttrAccessGroup as String: accessGroup,
            kSecReturnRef as String:          true
        ]
        var keyResult: CFTypeRef?
        guard SecItemCopyMatching(keyQuery as CFDictionary, &keyResult) == errSecSuccess,
              let keyRef = keyResult else { return nil }
        let privKey = keyRef as! SecKey
        guard let keyAttrs = SecKeyCopyAttributes(privKey) as? [String: Any],
              let pubKeyHash = keyAttrs[kSecAttrApplicationLabel as String] as? Data else {
            return nil
        }

        // Step 2: retrieve the identity by that public-key hash. Because the cert
        // was stored with a matching pkhh, iOS resolves the cert+key pair here.
        let idQuery: [String: Any] = [
            kSecClass as String:                kSecClassIdentity,
            kSecAttrApplicationLabel as String: pubKeyHash,
            kSecAttrAccessGroup as String:      accessGroup,
            kSecReturnRef as String:            true
        ]
        var idResult: CFTypeRef?
        guard SecItemCopyMatching(idQuery as CFDictionary, &idResult) == errSecSuccess,
              let idRef = idResult else { return nil }
        return (idRef as! SecIdentity)
    }

    static func deleteLeafItems(domain: String) {
        let lbl = leafLabel(domain)
        let tag = leafTag(domain)
        SecItemDelete([kSecClass as String: kSecClassCertificate,
                       kSecAttrLabel as String: lbl,
                       kSecAttrAccessGroup as String: accessGroup] as CFDictionary)
        SecItemDelete([kSecClass as String: kSecClassKey,
                       kSecAttrApplicationTag as String: tag,
                       kSecAttrAccessGroup as String: accessGroup] as CFDictionary)
    }

    static func deleteAllLeafItems(domains: [String]) {
        for domain in domains {
            deleteLeafItems(domain: domain)
        }
    }

    private static let leafPrefix = "mdns.leaf."
    private static func leafLabel(_ domain: String) -> String { leafPrefix + domain }
    private static func leafTag(_ domain: String) -> Data { Data(leafLabel(domain).utf8) }

    // MARK: - Access class migration

    static let migrationFlag = "keychainAccessClassMigrated"
    private static let logger = Logger(subsystem: "com.mDNSShark", category: "KeychainStore")

    /// One-time move of items saved by 1.15 and earlier, whose keys are unreadable while the phone is locked. App process only.
    /// The CA is updated in place and never deleted: on any failure it stays as it was and the next launch tries again.
    static func migrateAccessClassIfNeeded(
        defaults: UserDefaults = .standard,
        update: (CFDictionary, CFDictionary) -> OSStatus = { SecItemUpdate($0, $1) }
    ) {
        guard !defaults.bool(forKey: migrationFlag) else { return }
        let caItems: [[String: Any]] = [
            [kSecClass as String: kSecClassCertificate, kSecAttrLabel as String: certLabel, kSecAttrAccessGroup as String: accessGroup],
            [kSecClass as String: kSecClassKey, kSecAttrLabel as String: keyLabel, kSecAttrAccessGroup as String: accessGroup]
        ]
        for query in caItems {
            let (status, found) = attributes(of: query)
            if status == errSecItemNotFound { continue }
            guard status == errSecSuccess else {
                logger.error("access class migration postponed: lookup status \(status)")
                return
            }
            if found.allSatisfy(hasNewAccessClass) { continue }
            let updated = update(query as CFDictionary, [kSecAttrAccessible as String: accessClass] as CFDictionary)
            guard updated == errSecSuccess, attributes(of: query).items.allSatisfy(hasNewAccessClass) else {
                logger.error("access class migration postponed: update status \(updated)")
                return
            }
        }
        guard deleteOldLeafItems() else { return }
        defaults.set(true, forKey: migrationFlag)
    }

    /// Removes only leaves with the old access class, so one minted by a running tunnel survives; the extension mints the others again.
    private static func deleteOldLeafItems() -> Bool {
        let kinds: [(itemClass: CFString, name: CFString)] = [
            (kSecClassKey, kSecAttrApplicationTag), (kSecClassCertificate, kSecAttrLabel)
        ]
        for (itemClass, name) in kinds {
            let (status, found) = attributes(of: [kSecClass as String: itemClass, kSecAttrAccessGroup as String: accessGroup])
            guard status == errSecSuccess || status == errSecItemNotFound else { return false }
            for item in found where !hasNewAccessClass(item) {
                let value = item[name as String]
                let text = (value as? String) ?? (value as? Data).flatMap { String(bytes: $0, encoding: .utf8) }
                guard let value, let text, text.hasPrefix(leafPrefix) else { continue }
                SecItemDelete([kSecClass as String: itemClass, name as String: value,
                               kSecAttrAccessGroup as String: accessGroup] as CFDictionary)
            }
        }
        return true
    }

    private static func attributes(of query: [String: Any]) -> (status: OSStatus, items: [[String: Any]]) {
        var query = query
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        query[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        return (status, result as? [[String: Any]] ?? [])
    }

    private static func hasNewAccessClass(_ item: [String: Any]) -> Bool {
        item[kSecAttrAccessible as String] as? String == accessClass as String
    }
}

enum KeychainError: Error, LocalizedError {
    case status(OSStatus)
    var errorDescription: String? {
        switch self {
        case .status(let s): return "Keychain error (OSStatus \(s)). Check App Group entitlements."
        }
    }
}
