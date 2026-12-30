import Foundation

/// The only place that names severities and statuses, so every screen, report, widget and VoiceOver label says the same word.
public enum FindingTerm: CaseIterable, Sendable {
    case critical, warning, informational, accepted, advisory, noFindings, noWarnings, pending, notChecked

    /// As a title: "No findings".
    public var label: String {
        switch self {
        case .critical:      "Critical"
        case .warning:       "Warning"
        case .informational: "Informational"
        case .accepted:      "Accepted"
        case .advisory:      "Vendor advisory"
        case .noFindings:    "No findings"
        case .noWarnings:    "No warnings"
        case .pending:       "Pending"
        case .notChecked:    "Not checked"
        }
    }

    /// Inside a sentence: "no findings".
    public var word: String { label.lowercased() }

    /// The title of a list of them.
    public var plural: String {
        switch self {
        case .warning:  "Warnings"
        case .advisory: "Vendor advisories"
        default:        label
        }
    }

    /// Findings of this kind: "1 warning", "2 warnings", "3 informational".
    public func count(_ n: Int) -> String {
        if self == .advisory { return n == 1 ? "1 advisory" : "\(n) advisories" }
        return "\(n) \((n == 1 ? label : plural).lowercased())"
    }

    /// Devices with this status: "16 warning" is 16 devices, however many warnings they have.
    public func devices(_ n: Int) -> String { "\(n) \(word)" }
}
