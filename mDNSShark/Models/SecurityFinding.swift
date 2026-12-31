// mDNSShark/Models/SecurityFinding.swift
import Foundation
import WidgetSnapshot

enum Severity: Int, Comparable, Codable {
    case informational = 0, warning = 1, critical = 2
    static func < (l: Severity, r: Severity) -> Bool { l.rawValue < r.rawValue }

    static let worstFirst: [Severity] = [.critical, .warning, .informational]

    var term: FindingTerm {
        switch self {
        case .critical:      return .critical
        case .warning:       return .warning
        case .informational: return .informational
        }
    }

    var label: String { term.label }
    var exportLabel: String { label.uppercased() }
}

enum FindingSource: String, Codable {
    case portRule = "Port", bonjourRule = "Bonjour", vendorAdvisory = "Vendor"
    /// The iPhone or iPad running the app, never a scanned device.
    case thisPhone = "This device"
    /// The Wi-Fi network, listed under its router.
    case wifi = "Wi-Fi"

    var foundBy: String {
        switch self {
        case .portRule: return "Port scan"
        case .wifi:     return "iOS, for the Wi-Fi this phone is on"
        default:        return "Bonjour announcement"
        }
    }
}

/// The kind of weakness a finding shows, by its CWE number. An open port alone has none.
enum Weakness: Int, Equatable {
    case cleartext = 319, brokenCryptography = 327

    var label: String { "CWE-\(rawValue)" }
    var name: String {
        switch self {
        case .cleartext:          return "Cleartext Transmission of Sensitive Information"
        case .brokenCryptography: return "Use of a Broken or Risky Cryptographic Algorithm"
        }
    }
    var url: URL? { URL(string: "https://cwe.mitre.org/data/definitions/\(rawValue).html") }
}

/// One CVE inside a `CVETier` - enough to show a title and link out to its
/// NVD detail page without a second lookup.
struct CVETierEntry: Identifiable, Equatable {
    var id: String { cveID }
    let cveID: String
    let title: String
}

/// A named group of CVEs shown as a tappable capsule (e.g. "37 High/Crit")
/// that expands to its own list, instead of dumping every ID inline -
/// `vendorAdvisoryFinding` can attach dozens of CVEs to one finding.
struct CVETier: Identifiable, Equatable {
    var id: String { label }
    let label: String
    let severity: Severity
    let entries: [CVETierEntry]

    var cveIDs: [String] { entries.map(\.cveID) }
}

struct SecurityFinding: Identifiable, Equatable {
    private(set) var id: UUID
    let deviceID: UUID
    let deviceName: String
    let deviceIcon: String
    /// The network's own name for the device, set only when `deviceName` shows the user's saved name instead.
    let rawName: String?
    let severity: Severity
    let title: String
    let description: String
    let recommendation: String
    let source: FindingSource
    let cveID: String?
    let referenceURL: URL?
    let cveTiers: [CVETier]
    /// The open port the finding is about.
    let port: Int?
    let weakness: Weakness?
    /// What an acceptance is stored under; nil for a finding that cannot be accepted.
    let acceptKey: String?
    /// When the user accepted it, nil while it counts as critical or a warning.
    var acceptedAt: Date?
    /// When this app first recorded it, which is later than the finding itself for one that was there before; nil for a device that is not saved.
    var firstSeen: Date?
    /// True when the latest scan is the first to see it on a device that was known before.
    var isNew = false
    /// What an SSH server said it accepts, once the user asked it.
    var loginMethods: String?
    /// True only when that check got an answer.
    var knowsLoginMethods = false
    /// The device's manufacturer as the scan knows it, nil when unknown.
    var vendor: String?

    init(
        id: UUID = UUID(),
        deviceID: UUID,
        deviceName: String,
        deviceIcon: String,
        rawName: String? = nil,
        severity: Severity,
        title: String,
        description: String,
        recommendation: String,
        source: FindingSource,
        cveID: String? = nil,
        referenceURL: URL? = nil,
        cveTiers: [CVETier] = [],
        port: Int? = nil,
        weakness: Weakness? = nil,
        acceptKey: String? = nil,
        acceptedAt: Date? = nil
    ) {
        self.id = id
        self.deviceID = deviceID
        self.deviceName = deviceName
        self.deviceIcon = deviceIcon
        self.rawName = rawName
        self.severity = severity
        self.title = title
        self.description = description
        self.recommendation = recommendation
        self.source = source
        self.cveID = cveID
        self.referenceURL = referenceURL
        self.cveTiers = cveTiers
        self.port = port
        self.weakness = weakness
        self.acceptKey = acceptKey
        self.acceptedAt = acceptedAt
    }

    /// Same finding with a different identity, so a re-assessment can keep an unchanged row's ID.
    func withID(_ id: UUID) -> SecurityFinding {
        var copy = self
        copy.id = id
        return copy
    }
}

extension SecurityFinding {
    static let advisoryLabel = "Vendor advisory"

    /// The open SSH port itself, not the finding about its algorithms.
    var isSSH: Bool { source == .portRule && port == 22 && severity == .warning }

    /// What the app did not check, so the finding is not read as more than it is.
    var notVerified: [String] {
        let version = "Whether this software version has known vulnerabilities"
        switch (source, port) {
        case (.vendorAdvisory, _): return ["Whether this model and its firmware are affected"]
        case (.bonjourRule, _): return ["Whether the service answers: only its announcement was heard"]
        case (.portRule, 22?): return (isSSH && !knowsLoginMethods ? ["Which login methods it accepts"] : []) + [version]
        case (.portRule, 21?), (.portRule, 23?): return ["Which accounts it accepts: no login was tried", version]
        case (.portRule, 80?), (.portRule, 8080?), (.portRule, 443?), (.portRule, 8443?): return ["The strength of its password: no login was tried", version]
        case (.portRule, 139?), (.portRule, 445?): return ["Which shares open without a password", version]
        case (.portRule, 554?): return ["Whether the stream plays without a password", version]
        case (.portRule, _?): return ["Which login it asks for", version]
        default: return []
        }
    }

    /// An advisory is about the maker, so it never reads as a warning about this device.
    var label: String { source == .vendorAdvisory ? Self.advisoryLabel : severity.label }
    var exportLabel: String { source == .vendorAdvisory ? FindingTerm.advisory.label.uppercased() : (acceptedAt == nil ? "" : FindingTerm.accepted.label.uppercased() + ", ") + severity.exportLabel }

    /// A device's own critical or warning finding that the user has not accepted.
    var countsAsWarning: Bool { severity >= .warning && source != .vendorAdvisory && source != .thisPhone && acceptedAt == nil }

    struct Step: Equatable {
        let symbol: String
        let text: String
    }

    /// The recommendation, one sentence per step.
    var steps: [Step] {
        recommendation.components(separatedBy: ". ").filter { !$0.isEmpty }.map {
            let text = $0.hasSuffix(".") ? String($0.dropLast()) : $0
            return Step(symbol: Self.symbol(for: text.lowercased()), text: text)
        }
    }

    /// The first word that matches decides.
    private static func symbol(for step: String) -> String {
        let symbols = [("password", "key.fill"), ("auth", "key.fill"), ("rtsp", "video.slash.fill"), ("firmware", "arrow.down.circle.fill"),
                       ("patched", "arrow.down.circle.fill"), ("disable", "power"), ("turn", "power"), ("restrict", "lock.fill"), ("limit", "lock.fill")]
        return symbols.first { step.contains($0.0) }?.1 ?? "checkmark.circle.fill"
    }
}

extension Sequence where Element == SecurityFinding {
    /// Worst severity from findings about this device itself; vendor advisories flag the manufacturer and accepted findings are fine by the user, so neither counts.
    var worstDeviceSeverity: Severity? {
        filter { $0.source != .vendorAdvisory && $0.acceptedAt == nil }.map(\.severity).max()
    }

    var hasVendorAdvisory: Bool { contains { $0.source == .vendorAdvisory } }
}
