// mDNSShark/DesignSystem/FoldableSection.swift
import SwiftUI

/// A list section whose header shows a count and folds it; what is folded is remembered by the owner.
struct FoldableSection<Content: View>: View {
    let title: String
    let count: Int
    var footer: String?
    @Binding var folded: FoldedSections
    @ViewBuilder let content: Content

    var body: some View {
        let isFolded = folded.contains(title)
        Section {
            if !isFolded { content }
        } header: {
            FoldHeader(title: title, count: count, isFolded: isFolded) { folded.toggle(title) }
        } footer: {
            if !isFolded, let footer { Text(footer) }
        }
    }
}

/// The title, count and chevron that fold what is below them.
struct FoldHeader: View {
    let title: String
    let count: Int
    let isFolded: Bool
    let toggle: () -> Void

    var body: some View {
        Button(action: toggle) {
            HStack(spacing: 8) {
                Text(title).fontWeight(.semibold).foregroundStyle(Color.primary)
                Text(verbatim: "\(count)").monospacedDigit().foregroundStyle(Color.secondary)
                Spacer(minLength: 0)
                Image(systemName: isFolded ? "chevron.right" : "chevron.down").font(.footnote.weight(.semibold)).foregroundStyle(AppColors.infoText)
            }
            .font(.body).textCase(nil)
            .frame(minHeight: 44).contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(title), \(count)")
        .accessibilityValue(isFolded ? "Collapsed" : "Expanded")
        .accessibilityAddTraits([.isHeader, .isButton])
    }
}

/// Which sections of a list are folded, as one stored string.
struct FoldedSections: RawRepresentable, Equatable {
    private(set) var titles: Set<String>

    init(titles: Set<String>) { self.titles = titles }
    init(rawValue: String) { titles = Set(rawValue.split(separator: "|").map(String.init)) }
    var rawValue: String { titles.sorted().joined(separator: "|") }

    func contains(_ title: String) -> Bool { titles.contains(title) }
    mutating func toggle(_ title: String) { titles.formSymmetricDifference([title]) }
}
