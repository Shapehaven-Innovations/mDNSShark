// mDNSShark/DesignSystem/AppBadge.swift
import SwiftUI

extension View {
    /// The one look of every pill in the app: same font, height and side padding, for badges and filter chips.
    func pill(_ fill: Color, text: Color = .white) -> some View {
        font(.footnote.weight(.medium))
            .foregroundStyle(text)
            .padding(.horizontal, 10).padding(.vertical, 4)
            .background(fill, in: Capsule())
    }
}

struct AppBadge: View {
    let text: String
    let color: Color
    /// Texts the pill may show elsewhere: it takes the width of the longest, so a column of pills lines up.
    var sizedFor: [String] = []

    var body: some View {
        ZStack {
            ForEach(sizedFor, id: \.self) { Text($0).hidden() }
            Text(text)
        }
        .pill(color)
    }
}

/// A pill that filters or picks a value; the tap area is taller than the pill.
struct FilterChip: View {
    let title: String
    var symbol: String?
    var isOn = false
    var color = AppColors.Badge.info
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Group {
                if let symbol { Label(title, systemImage: symbol) } else { Text(title) }
            }
            .pill(isOn ? color : Color(.tertiarySystemFill), text: isOn ? .white : .primary)
            .tapTarget()
        }
        // Works for several chips in one List row too.
        .buttonStyle(.borderless)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}
