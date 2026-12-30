// mDNSShark/DesignSystem/AppBadge.swift
import SwiftUI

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
            .font(.footnote.weight(.medium))
            .foregroundColor(.white)
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(color)
            .clipShape(Capsule())
    }
}
