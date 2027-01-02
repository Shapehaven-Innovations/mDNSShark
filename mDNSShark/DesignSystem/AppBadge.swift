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
    /// The pills under each other at the top of a device's page, all of one width.
    private static let deviceTexts = ["Unrecognized", "Other network"]
    static let unrecognized = AppBadge(text: deviceTexts[0], color: AppColors.Badge.critical, sizedFor: deviceTexts)
    static let otherNetwork = AppBadge(text: deviceTexts[1], color: AppColors.Badge.neutral, sizedFor: deviceTexts)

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
    var isOn = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .pill(isOn ? AppColors.Badge.info : Color(.tertiarySystemFill), text: isOn ? .white : .primary)
                .tapTarget()
        }
        // Works for several chips in one List row too.
        .buttonStyle(.borderless)
        .accessibilityAddTraits(isOn ? .isSelected : [])
    }
}

/// The chosen value of a menu that filters a list, with the mark that it opens.
struct MenuValueLabel: View {
    let text: String

    var body: some View {
        HStack(spacing: 4) {
            Text(text)
            Image(systemName: "chevron.up.chevron.down").font(.footnote.weight(.semibold))
        }
        .fixedSize()
        .tapTarget()
    }
}
