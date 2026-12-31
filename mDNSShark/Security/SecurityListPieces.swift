// mDNSShark/Security/SecurityListPieces.swift
import SwiftUI
import WidgetSnapshot

enum SecurityListText {
    static let new = "New since the last scan"

    static func scanned(at date: Date?, new: Int) -> String? {
        guard let date else { return nil }
        let time = "Scanned \(date.formatted(date: Calendar.current.isDateInToday(date) ? .omitted : .abbreviated, time: .shortened))"
        return new == 0 ? time : "\(time) · \(new) \(Self.new.lowercased())"
    }

    /// Says what was looked for, never that all is fine.
    static func empty(_ coverage: ScanCoverage?) -> String {
        if let coverage, coverage.checked == 0 { return coverage.emptyTitle }
        return "\(FindingTerm.noFindings.label) on the checked ports."
    }
}

/// One foldable part of the Security list. A row is one finding, on one device or on several.
struct SecurityListSection: Identifiable {
    typealias Group = (title: String, findings: [SecurityFinding])
    let title: String
    let groups: [Group]
    var id: String { title }

    /// The severities worst first, then what the user accepted; empty ones are left out.
    static func all(open: [SecurityFinding], accepted: [SecurityFinding]) -> [SecurityListSection] {
        let severities = Severity.worstFirst.map { severity in (severity.term.plural, open.filter { $0.severity == severity }) }
        return (severities + [(FindingTerm.accepted.plural, accepted)]).filter { !$0.1.isEmpty }
            .map { SecurityListSection(title: $0.0, groups: SecurityViewModel.groupedByTitle($0.1)) }
    }
}

extension FoldedSections {
    static let securityKey = "foldedSecuritySections2"
    static let securityDefault = FoldedSections(titles: [FindingTerm.informational.plural, FindingTerm.accepted.plural, FindingTerm.advisory.plural])
}
