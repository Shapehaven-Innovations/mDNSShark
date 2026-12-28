import Foundation

/// One value a probe received from a device, shown as it arrived.
public struct DeviceFact: Equatable, Hashable, Codable, Sendable {
    /// Longer values end in an ellipsis, so a hostile reply cannot fill the screen and the cut is visible.
    public static let maxValueLength = 512

    /// What the value is, for example "Server", "Title" or "Firmware".
    public var label: String
    public var value: String
    public var source: EnrichmentSource
    /// The port that answered, nil for a discovery protocol.
    public var port: Int?

    /// Trims the value; nil when nothing is left to show.
    public init?(label: String, value: String?, source: EnrichmentSource, port: Int? = nil) {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else { return nil }
        self.label = label
        self.value = trimmed.count > Self.maxValueLength ? trimmed.prefix(Self.maxValueLength) + "…" : trimmed
        self.source = source
        self.port = port
    }

    /// One fact is kept per key. Without a port the protocol is part of it, so two protocols can each name a model.
    struct Key: Hashable {
        let label: String
        let port: Int?
        let source: EnrichmentSource?
    }
    var key: Key { Key(label: label, port: port, source: port == nil ? source : nil) }
}

/// The readable fields of a certificate a device presented.
public struct TLSCertificateSummary: Equatable, Hashable, Codable, Sendable {
    public var subjectCN: String?
    public var issuerCN: String?
    /// DNS names and IP addresses the certificate lists.
    public var sans: [String]
    public var notBefore: Date?
    public var notAfter: Date?
    /// Lowercase hex without separators, over the whole certificate.
    public var sha256: String
    public var isSelfSigned: Bool
    /// Whether iOS trusts the chain; nil when that was not checked.
    public var verifiedBySystem: Bool?

    public init(subjectCN: String? = nil, issuerCN: String? = nil, sans: [String] = [], notBefore: Date? = nil, notAfter: Date? = nil,
                sha256: String, isSelfSigned: Bool, verifiedBySystem: Bool? = nil) {
        self.subjectCN = subjectCN
        self.issuerCN = issuerCN
        self.sans = sans
        self.notBefore = notBefore
        self.notAfter = notAfter
        self.sha256 = sha256
        self.isSelfSigned = isSelfSigned
        self.verifiedBySystem = verifiedBySystem
    }
}
