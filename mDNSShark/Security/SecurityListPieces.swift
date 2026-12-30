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

}

/// What the Security list shows: every open finding, one severity, or what the user accepted.
enum SecurityFilter: Hashable, CaseIterable, Identifiable {
    case all, only(Severity), accepted

    static let allCases: [SecurityFilter] = [.all] + Severity.worstFirst.map(SecurityFilter.only) + [.accepted]
    var id: Self { self }

    var label: String {
        switch self {
        case .all: return "All findings"
        case .only(let severity): return severity.term.plural
        case .accepted: return FindingTerm.accepted.plural
        }
    }

    /// Says what was looked for, never that all is fine.
    func emptyText(_ coverage: ScanCoverage?) -> String {
        if self != .accepted, let coverage, coverage.checked == 0 { return coverage.emptyTitle }
        switch self {
        case .all: return "\(FindingTerm.noFindings.label) on the checked ports."
        case .only(let severity): return "No \(severity.term.word) findings on the checked ports."
        case .accepted: return "Findings you accept are listed here."
        }
    }
}

/// One device in the by-device list, with the count of its worst severity.
struct DeviceFindingsRow: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    /// Never empty, worst first.
    let findings: [SecurityFinding]

    var body: some View {
        let worst = findings[0]
        let term = worst.acceptedAt == nil ? worst.severity.term : .accepted
        let count = term.count(worst.acceptedAt == nil ? findings.filter { $0.severity == worst.severity }.count : findings.count)
        let name = worst.deviceName.components(separatedBy: " · ")
        AdaptiveRow(spacing: 12) {
            Image(systemName: worst.deviceIcon).foregroundStyle(worst.statusColor).frame(minWidth: 28).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                // One line, cut in the middle like on the map; the next page has the whole name.
                Text(verbatim: name[0]).fontWeight(.semibold).lineLimit(dynamicTypeSize.isAccessibilitySize ? nil : 1).truncationMode(.middle)
                Text(verbatim: (name.dropFirst() + [count]).joined(separator: " · ")).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if !dynamicTypeSize.isAccessibilitySize {
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.tertiary).accessibilityHidden(true)
            }
        }
        .multilineTextAlignment(.leading)
        .padding(.vertical, 4)
        .contentShape(Rectangle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: "\(worst.deviceName), \(count)"))
    }
}
