// mDNSShark/DesignSystem/DetailRow.swift
import SwiftUI

/// A label and value row for detail cards.
struct DetailRow: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let label: String
    let value: String
    var selectable: Bool = false
    /// Set for a value that must not break in the middle, such as a MAC address.
    var whole: Bool = false
    var valueColor: Color = .primary

    var body: some View {
        // Side by side with shared baselines; at accessibility sizes the value goes under its label.
        let stacked = dynamicTypeSize.isAccessibilitySize
        let layout = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
                             : AnyLayout(HStackLayout(alignment: .firstTextBaseline))
        // Text with spaces can wrap between words, so it is held to one line only when stacked.
        let oneLine = whole && (stacked || !value.contains(" "))
        layout {
            Text(label).foregroundColor(.secondary).font(.subheadline)
            if !stacked { Spacer() }
            if selectable {
                Text(value).font(.subheadline.weight(.medium)).multilineTextAlignment(stacked ? .leading : .trailing)
                    .foregroundStyle(valueColor)
                    .textSelection(.enabled)
            } else {
                Text(value).font(.subheadline.weight(.medium)).multilineTextAlignment(stacked ? .leading : .trailing)
                    .foregroundStyle(valueColor)
            }
        }
        .wholeValue(oneLine)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

extension View {
    /// Keeps a MAC address or CVE number on one line, shrinking it to fit instead of breaking or cutting it.
    func wholeValue(_ active: Bool = true) -> some View {
        lineLimit(active ? 1 : nil).minimumScaleFactor(active ? 0.25 : 1)
    }
}
