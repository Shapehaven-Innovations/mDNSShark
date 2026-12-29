// mDNSShark/Requests/TrustStore.swift
import CryptoKit
import Foundation
import Security
import os

/// Certificates the user approved by hand, one leaf fingerprint per host and port. Public hosts are never stored or returned.
@MainActor
final class TrustStore: ObservableObject {
    /// "host:port" to the leaf's SHA-256 in lowercase hex.
    @Published private(set) var approvals: [String: String] = [:]
    /// Changes not yet on disk, for example because the phone was locked; nil removes an entry.
    private var pending: [String: String?] = [:]
    /// False while the file exists but cannot be read, so `approvals` may lack some entries.
    private var isLoaded = false
    var hasUnsavedChanges: Bool { !pending.isEmpty }

    private let fileURL: URL
    private let logger = Logger(subsystem: "com.mDNSShark", category: "TrustStore")

    init(fileURL: URL = RequestFiles.directory.appendingPathComponent("trust.json")) {
        self.fileURL = fileURL
        load()
    }

    /// Unsaved changes are kept on top of what the file holds.
    func load() {
        var stored: [String: String] = [:]
        switch RequestFiles.read([String: String].self, from: fileURL) {
        case .value(let value): stored = value
        case .missing, .damaged: break
        case .unreadable(let error):
            isLoaded = false
            logger.error("Could not read certificate approvals: \((error as NSError).code, privacy: .public)")
            return
        }
        isLoaded = true
        Self.apply(pending, to: &stored)
        approvals = stored
    }

    func approval(host: String, port: Int) -> String? { Self.approval(in: approvals, host: host, port: port) }

    /// False when the host is public or the fingerprint is not a SHA-256; nothing is stored then.
    @discardableResult
    func approve(host: String, port: Int, sha256: String) -> Bool {
        let hash = sha256.lowercased()
        guard let key = Self.key(host: host, port: port), hash.utf8.count == 64, hash.allSatisfy(\.isHexDigit) else { return false }
        change(key, to: hash)
        return true
    }

    func revoke(host: String, port: Int) {
        guard let key = Self.key(host: host, port: port), !isLoaded || approvals[key] != nil else { return }
        change(key, to: nil)
    }

    /// Call when the scene becomes active.
    func retryPendingWrite() {
        if !isLoaded { load() }
        if hasUnsavedChanges { save() }
    }

    /// The approvals as they are now, in the form `RequestSender` takes.
    func snapshot() -> @Sendable (String, Int) -> String? {
        let approvals = approvals
        return { Self.approval(in: approvals, host: $0, port: $1) }
    }

    private func change(_ key: String, to hash: String?) {
        approvals[key] = hash
        pending.updateValue(hash, forKey: key)
        save()
    }

    private func save() {
        do {
            approvals = try RequestFiles.update(fileURL, initial: [:]) { Self.apply(pending, to: &$0) }
            pending = [:]
            isLoaded = true
        } catch {
            logger.error("Could not save certificate approvals: \((error as NSError).code, privacy: .public)")
        }
    }

    private static func apply(_ changes: [String: String?], to approvals: inout [String: String]) {
        for (key, hash) in changes { approvals[key] = hash }
    }

    private nonisolated static func approval(in approvals: [String: String], host: String, port: Int) -> String? {
        key(host: host, port: port).flatMap { approvals[$0] }
    }

    /// Nil for a public host, so a damaged or edited file cannot loosen trust for one either.
    private nonisolated static func key(host: String, port: Int) -> String? {
        guard RequestTargetPolicy.isLocal(host), let host = RequestTargetPolicy.canonicalHost(host) else { return nil }
        return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    nonisolated static func leaf(of trust: SecTrust) -> SecCertificate? {
        (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first
    }

    nonisolated static func sha256(of trust: SecTrust) -> String? {
        leaf(of: trust).map { SHA256.hash(data: SecCertificateCopyData($0) as Data).map { String(format: "%02x", $0) }.joined() }
    }
}
