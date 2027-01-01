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
    /// Set for text received from a device: it wraps without added hyphens, and a long press copies the exact value.
    var literal: Bool = false

    var body: some View {
        // Side by side with shared baselines; at accessibility sizes the value goes under its label.
        let stacked = dynamicTypeSize.isAccessibilitySize
        let layout = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
                             : AnyLayout(HStackLayout(alignment: .firstTextBaseline))
        // Text with spaces can wrap between words, so it is held to one line only when stacked.
        let oneLine = whole && (stacked || !value.contains(" "))
        layout {
            Text(label).foregroundColor(.secondary).font(.body)
            if !stacked { Spacer() }
            if literal {
                Text(verbatim: value.wrappingWithoutHyphens(longerThan: stacked ? 8 : 24)).font(.body.weight(.medium))
                    .multilineTextAlignment(stacked ? .leading : .trailing)
                    .foregroundStyle(valueColor)
                    .accessibilityLabel(Text(verbatim: value))
                    .contextMenu { Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = value } }
            } else if selectable {
                Text(value).font(.body.weight(.medium)).multilineTextAlignment(stacked ? .leading : .trailing)
                    .foregroundStyle(valueColor)
                    .textSelection(.enabled)
            } else {
                Text(value).font(.body.weight(.medium)).multilineTextAlignment(stacked ? .leading : .trailing)
                    .foregroundStyle(valueColor)
            }
        }
        .wholeValue(oneLine)
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

extension String {
    /// For display only: lets words longer than `limit` break anywhere, because iOS otherwise adds a hyphen that is not in the value.
    func wrappingWithoutHyphens(longerThan limit: Int) -> String {
        split(separator: "\n", omittingEmptySubsequences: false).map { line in
            line.split(separator: " ", omittingEmptySubsequences: false)
                .map { $0.count > limit ? $0.map(String.init).joined(separator: "\u{200B}") : String($0) }
                .joined(separator: " ")
        }.joined(separator: "\n")
    }
}

extension String {
    /// For display only: a URL breaks after its separators, and inside a part only when that part is longer than `limit`.
    func wrappingAsAddress(longerThan limit: Int) -> String {
        var result = "", part = ""
        func close() { result += part.wrappingWithoutHyphens(longerThan: limit) }
        for character in self {
            part.append(character)
            if "/?&=.".contains(character) {
                close()
                result += "\u{200B}"
                part = ""
            }
        }
        close()
        return result
    }
}

extension View {
    /// Keeps a MAC address or CVE number on one line, shrinking it to fit instead of breaking or cutting it.
    func wholeValue(_ active: Bool = true) -> some View {
        lineLimit(active ? 1 : nil).minimumScaleFactor(active ? 0.25 : 1)
    }
}
