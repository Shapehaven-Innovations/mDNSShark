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
    /// True after a failed write, for example because the phone locked.
    private(set) var hasUnsavedChanges = false

    private let fileURL: URL
    private let logger = Logger(subsystem: "com.mDNSShark", category: "TrustStore")

    init(fileURL: URL = RequestFiles.directory.appendingPathComponent("trust.json")) {
        self.fileURL = fileURL
        load()
    }

    func load() {
        approvals = RequestFiles.read([String: String].self, from: fileURL) ?? [:]
        hasUnsavedChanges = false
    }

    func approval(host: String, port: Int) -> String? { Self.approval(in: approvals, host: host, port: port) }

    /// False when the host is public or the fingerprint is not a SHA-256; nothing is stored then.
    @discardableResult
    func approve(host: String, port: Int, sha256: String) -> Bool {
        let hash = sha256.lowercased()
        guard let key = Self.key(host: host, port: port), hash.utf8.count == 64, hash.allSatisfy(\.isHexDigit) else { return false }
        approvals[key] = hash
        save()
        return true
    }

    func revoke(host: String, port: Int) {
        guard let key = Self.key(host: host, port: port), approvals.removeValue(forKey: key) != nil else { return }
        save()
    }

    /// Call when the scene becomes active.
    func retryPendingWrite() {
        if hasUnsavedChanges { save() }
    }

    /// The approvals as they are now, in the form `RequestSender` takes.
    func snapshot() -> @Sendable (String, Int) -> String? {
        let approvals = approvals
        return { Self.approval(in: approvals, host: $0, port: $1) }
    }

    private func save() {
        do {
            try RequestFiles.write(approvals, to: fileURL)
            hasUnsavedChanges = false
        } catch {
            hasUnsavedChanges = true
            logger.error("Could not save certificate approvals: \((error as NSError).code, privacy: .public)")
        }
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
