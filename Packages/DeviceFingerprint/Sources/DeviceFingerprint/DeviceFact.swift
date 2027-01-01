import Foundation

extension String {
    /// Text from a device without the characters that could hide or reorder what is read: a line break or tab becomes a space,
    /// other control characters and the Unicode direction marks go. Every visible character stays.
    public var removingControls: String {
        var out = String.UnicodeScalarView()
        for scalar in unicodeScalars {
            switch scalar.value {
            case 0x09, 0x0A, 0x2028, 0x2029: out.append(" ")
            case 0x061C, 0x200E, 0x200F, 0x202A...0x202E, 0x2066...0x2069: break
            default: if scalar.properties.generalCategory != .control { out.append(scalar) }
            }
        }
        return String(out)
    }
}

/// One value a probe received from a device, shown as it arrived.
public struct DeviceFact: Equatable, Hashable, Codable, Sendable {
    /// Longer values are cut, with the full length in the text, so a hostile reply cannot fill the screen and the cut is visible.
    public static let maxValueLength = 4_096
    /// Limits against a reply made to fill memory. What they drop is counted in a "Not kept" fact.
    public static let maxPerDevice = 1_500, maxHeadersPerPort = 64, maxPagePerPort = 256, maxPerMainLabel = 8

    /// Labels that findings are derived from.
    public static let loginPage = "Login page"
    public static let legacySSH = "Legacy algorithms"
    /// A reply that was not read to its end, and values a limit dropped.
    public static let incomplete = "Incomplete"
    public static let notKept = "Not kept"
    public static let tlsError = "TLS error"
    public static let computerName = "Computer name"

    /// Labels shown without unfolding.
    public static let mainLabels: Set<String> = [
        "Status", "Server", "Title", "Realm", loginPage, "Name", "Model", "Model number", "Firmware", "Serial", "Manufacturer", "Vendor", "Banner", legacySSH,
        computerName, "Workgroup", tlsError, "Host key", incomplete, notKept
    ]

    /// Which limit counts the value.
    public enum Part: Codable, Sendable { case other, header, page }

    /// What is shown together: everything one port sent, or one answer of a protocol that has no port.
    public struct GroupID: Hashable, Sendable {
        public let port: Int?
        /// Nil when there is a port, as is `origin`.
        public let source: EnrichmentSource?
        public let origin: String?

        public init(port: Int?, source: EnrichmentSource?, origin: String? = nil) {
            self.port = port
            self.source = port == nil ? source : nil
            self.origin = port == nil ? origin : nil
        }

        /// Ports ascending, then sources by strength.
        static func isBefore(_ a: Self, _ b: Self) -> Bool {
            (a.port ?? .max, a.source?.rawValue ?? 0, a.origin ?? "") < (b.port ?? .max, b.source?.rawValue ?? 0, b.origin ?? "")
        }
    }

    /// What the value is, for example "Server", "Title" or "Firmware".
    public var label: String
    public var value: String
    public var source: EnrichmentSource
    /// The port that answered, nil for a discovery protocol.
    public var port: Int?
    /// Tells two answers of one source apart, for example "port 8200".
    public var origin: String?
    public var part: Part
    /// True when the device chose the label, as with a header name, so nothing may be derived from it.
    public var isDeviceLabel: Bool
    public private(set) var isCut: Bool

    /// The label when the app chose it. Findings and recognition read only this one.
    public var appLabel: String? { isDeviceLabel ? nil : label }
    public var isMain: Bool { appLabel.map(Self.mainLabels.contains) ?? false }
    public var group: GroupID { GroupID(port: port, source: source, origin: origin) }

    /// Removes control characters and trims the value; nil when nothing is left to show.
    public init?(label: String, value: String?, source: EnrichmentSource, port: Int? = nil, origin: String? = nil, part: Part = .other, isDeviceLabel: Bool = false) {
        guard let trimmed = value?.removingControls.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else { return nil }
        let count = trimmed.count
        isCut = count > Self.maxValueLength
        self.label = label
        self.value = isCut ? "\(trimmed.prefix(Self.maxValueLength))… (cut at \(Self.grouped(Self.maxValueLength)) of \(Self.grouped(count)) characters)" : trimmed
        self.source = source
        self.port = port
        self.origin = origin
        self.part = part
        self.isDeviceLabel = isDeviceLabel
    }

    /// "5,000", the same in every region like the rest of the app's English text.
    static func grouped(_ number: Int) -> String { number.formatted(.number.locale(Locale(identifier: "en_US"))) }

    /// A fact is a repeat only when all of this is equal.
    struct Key: Hashable {
        let label: String, value: String
        let isDeviceLabel: Bool
        let port: Int?
        let source: EnrichmentSource
        let origin: String?
    }
    var key: Key { Key(label: label, value: value, isDeviceLabel: isDeviceLabel, port: port, source: source, origin: origin) }

    /// True when `other` answers the same question, so a new scan's value replaces the earlier one.
    public func hasSameQuestion(as other: DeviceFact) -> Bool {
        label == other.label && isDeviceLabel == other.isDeviceLabel && port == other.port && source == other.source && origin == other.origin
    }
}

/// One value with the source that gave it, for a field where sources can differ.
public struct SourcedValue: Hashable, Sendable {
    public var value: String
    public var source: EnrichmentSource
    public var port: Int?

    public init(value: String, source: EnrichmentSource, port: Int? = nil) { (self.value, self.source, self.port) = (value, source, port) }
}

/// Applies the limits of `DeviceFact` and counts what they drop.
enum FactLimits {
    static func apply(_ facts: [DeviceFact], notKept earlier: [DeviceFact.GroupID: Int]) -> (facts: [DeviceFact], notKept: [DeviceFact.GroupID: Int]) {
        var notKept = earlier
        var perLabel: [DeviceFact.GroupID: [String: Int]] = [:], perPart: [DeviceFact.GroupID: [DeviceFact.Part: Int]] = [:]
        // The count fact is written again below.
        var kept = facts.filter { $0.appLabel != DeviceFact.notKept }.filter { fact in
            let group = fact.group
            let isKept: Bool
            if fact.isMain {
                perLabel[group, default: [:]][fact.label, default: 0] += 1
                isKept = perLabel[group]?[fact.label] ?? 0 <= DeviceFact.maxPerMainLabel
            } else {
                perPart[group, default: [:]][fact.part, default: 0] += 1
                let limit = fact.part == .header ? DeviceFact.maxHeadersPerPort : fact.part == .page ? DeviceFact.maxPagePerPort : .max
                isKept = perPart[group]?[fact.part] ?? 0 <= limit
            }
            if !isKept { notKept[group, default: 0] += 1 }
            return isKept
        }
        if kept.count > DeviceFact.maxPerDevice { dropFolded(&kept, &notKept) }
        for (group, count) in notKept.sorted(by: { DeviceFact.GroupID.isBefore($0.key, $1.key) }) where count > 0 {
            guard let fact = DeviceFact(label: DeviceFact.notKept, value: "\(DeviceFact.grouped(count)) more \(count == 1 ? "value" : "values")",
                                        source: group.source ?? .portBanner, port: group.port, origin: group.origin) else { continue }
            kept.append(fact)
        }
        return (kept, notKept)
    }

    /// Takes the last folded fact of the group that has the most, until the device fits.
    private static func dropFolded(_ facts: inout [DeviceFact], _ notKept: inout [DeviceFact.GroupID: Int]) {
        var folded: [DeviceFact.GroupID: [Int]] = [:]
        for (index, fact) in facts.enumerated() where !fact.isMain { folded[fact.group, default: []].append(index) }
        var dropped = Set<Int>()
        while facts.count - dropped.count > DeviceFact.maxPerDevice,
              let largest = folded.max(by: { $0.value.count != $1.value.count ? $0.value.count < $1.value.count : DeviceFact.GroupID.isBefore($1.key, $0.key) })?.key,
              let last = folded[largest]?.popLast() {
            dropped.insert(last)
            notKept[largest, default: 0] += 1
        }
        facts = facts.enumerated().filter { !dropped.contains($0.offset) }.map(\.element)
    }
}

/// The readable fields of a certificate a device presented.
public struct TLSCertificateSummary: Equatable, Hashable, Codable, Sendable {
    /// One part of a name, such as "Organization", or its object identifier when the app has no name for it.
    public struct NameField: Equatable, Hashable, Codable, Sendable {
        public var label: String, value: String
        public init(label: String, value: String) { (self.label, self.value) = (label, value) }
    }

    public var subjectCN: String?
    public var issuerCN: String?
    /// DNS names and IP addresses the certificate lists, and names of any other kind with that kind before them.
    public var sans: [String]
    public var notBefore: Date?
    public var notAfter: Date?
    /// Lowercase hex without separators, over the whole certificate.
    public var sha256: String
    public var isSelfSigned: Bool
    /// Whether iOS trusts the chain; nil when that was not checked.
    public var verifiedBySystem: Bool?
    /// The whole names in order; `subjectCN` and `issuerCN` are among them.
    public var subject: [NameField], issuer: [NameField]
    /// Lowercase hex.
    public var serial: String?
    /// "RSA 1024", or the object identifier of a key iOS cannot read.
    public var publicKey: String?
    public var signatureAlgorithm: String?
    public var extensions: [String]
    /// The certificates the device sent after this one.
    public var chain: [TLSCertificateSummary]

    /// Every value of the name field `label`.
    public func subject(_ label: String) -> [String] { subject.filter { $0.label == label }.map(\.value) }

    public init(subjectCN: String? = nil, issuerCN: String? = nil, sans: [String] = [], notBefore: Date? = nil, notAfter: Date? = nil,
                sha256: String, isSelfSigned: Bool, verifiedBySystem: Bool? = nil, subject: [NameField] = [], issuer: [NameField] = [], serial: String? = nil,
                publicKey: String? = nil, signatureAlgorithm: String? = nil, extensions: [String] = [], chain: [TLSCertificateSummary] = []) {
        self.subjectCN = subjectCN
        self.issuerCN = issuerCN
        self.sans = sans
        self.notBefore = notBefore
        self.notAfter = notAfter
        self.sha256 = sha256
        self.isSelfSigned = isSelfSigned
        self.verifiedBySystem = verifiedBySystem
        (self.subject, self.issuer, self.serial, self.publicKey) = (subject, issuer, serial, publicKey)
        (self.signatureAlgorithm, self.extensions, self.chain) = (signatureAlgorithm, extensions, chain)
    }
}
