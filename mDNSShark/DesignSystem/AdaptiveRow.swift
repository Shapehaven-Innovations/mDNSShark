// mDNSShark/DesignSystem/AdaptiveRow.swift
import SwiftUI

/// Side by side at normal text sizes, stacked at accessibility sizes where columns would break words apart.
struct AdaptiveRow<Content: View>: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    var spacing: CGFloat = 16
    @ViewBuilder let content: Content

    var body: some View {
        let layout = dynamicTypeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8))
                                                         : AnyLayout(HStackLayout(spacing: spacing))
        layout { content }
    }
}
