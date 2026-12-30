// mDNSShark/DesignSystem/CardView.swift
import SwiftUI

/// A grouped surface for screens that are not a List; it matches an inset grouped section.
struct CardView<Content: View>: View {
    let padding: CGFloat
    let content: Content

    init(padding: CGFloat = 16, @ViewBuilder content: () -> Content) {
        self.padding = padding
        self.content = content()
    }

    var body: some View {
        content
            .padding(padding)
            .background(Color(.secondarySystemGroupedBackground))
            .clipShape(RoundedRectangle(cornerRadius: 12))
    }
}

/// A card with its title above it, like a grouped list section header.
struct TitledCard<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.body.weight(.semibold)).padding(.horizontal, 16).accessibilityAddTraits(.isHeader)
            CardView {
                content.frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

extension View {
    /// A pushed screen: the system bar with its back button, over the grouped background.
    func detailScreen(_ title: String) -> some View {
        background(Color(.systemGroupedBackground))
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .modifier(PopsForLinks())
    }
}
