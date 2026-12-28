// mDNSShark/Models/SecurityFinding.swift
import Foundation

enum Severity: Int, Comparable, Codable {
    case informational = 0, warning = 1, critical = 2
    static func < (l: Severity, r: Severity) -> Bool { l.rawValue < r.rawValue }

    var label: String {
        switch self {
        case .critical:      return "Critical"
        case .warning:       return "Warning"
        case .informational: return "Informational"
        }
    }

    var exportLabel: String {
        switch self {
        case .critical:      return "CRITICAL"
        case .warning:       return "WARNING"
        case .informational: return "INFO"
        }
    }
}

enum FindingSource: String, Codable {
    case portRule = "Port", bonjourRule = "Bonjour", vendorAdvisory = "Vendor"
    /// The iPhone or iPad running the app, never a scanned device.
    case thisPhone = "This device"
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
    let id: UUID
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
        cveTiers: [CVETier] = []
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
    }

    /// Same finding with a different identity, so a re-assessment can keep an unchanged row's ID.
    func withID(_ id: UUID) -> SecurityFinding {
        SecurityFinding(
            id: id, deviceID: deviceID, deviceName: deviceName, deviceIcon: deviceIcon, rawName: rawName,
            severity: severity, title: title, description: description,
            recommendation: recommendation, source: source,
            cveID: cveID, referenceURL: referenceURL, cveTiers: cveTiers
        )
    }
}

extension Sequence where Element == SecurityFinding {
    /// Worst severity from findings about this device itself; vendor advisories are excluded because they flag the manufacturer, not the device.
    var worstDeviceSeverity: Severity? {
        filter { $0.source != .vendorAdvisory }.map(\.severity).max()
    }

    var hasVendorAdvisory: Bool { contains { $0.source == .vendorAdvisory } }
}
