// mDNSShark/DesignSystem/RowIcon.swift
import SwiftUI

/// The symbol at the start of a row, in a column of one width so the texts line up.
/// At accessibility sizes the row is stacked, so the symbol takes the width it needs.
struct RowIcon: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let systemName: String
    var color = AppColors.info
    var opacity = 1.0

    var body: some View {
        Image(systemName: systemName).font(.rowIcon).foregroundStyle(color).opacity(opacity)
            .frame(width: dynamicTypeSize.isAccessibilitySize ? nil : 36)
            .accessibilityHidden(true)
    }
}
