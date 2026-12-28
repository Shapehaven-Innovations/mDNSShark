// mDNSShark/DesignSystem/DetailRow.swift
import SwiftUI

/// A label and value row for detail cards.
struct DetailRow: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let label: String
    let value: String
    var selectable: Bool = false

    var body: some View {
        // Side by side with shared baselines; at accessibility sizes the value goes under its label.
        let stacked = dynamicTypeSize.isAccessibilitySize
        let layout = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
                             : AnyLayout(HStackLayout(alignment: .firstTextBaseline))
        layout {
            Text(label).foregroundColor(.secondary).font(.subheadline)
            if !stacked { Spacer() }
            if selectable {
                Text(value).font(.subheadline.weight(.medium)).multilineTextAlignment(stacked ? .leading : .trailing)
                    .textSelection(.enabled)
            } else {
                Text(value).font(.subheadline.weight(.medium)).multilineTextAlignment(stacked ? .leading : .trailing)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}
