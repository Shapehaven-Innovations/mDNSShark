// mDNSShark/DesignSystem/Box.swift
import SwiftUI

/// The measures of the box every screen shows its rows in, taken from the packet list.
enum Box {
    static let corner: CGFloat = 12
    static let margin: CGFloat = 16
    static let inset: CGFloat = 16
    static let rowPadding: CGFloat = 10
    /// Above a box that has no title.
    static let gap: CGFloat = 16
    static let color = Color(.secondarySystemGroupedBackground)
}

/// Where a list row sits in its box, which decides the corners it rounds and whether a divider follows.
enum BoxPart: Equatable {
    case only, first, middle, last

    init(isFirst: Bool, isLast: Bool) {
        switch (isFirst, isLast) {
        case (true, true): self = .only
        case (true, false): self = .first
        case (false, false): self = .middle
        case (false, true): self = .last
        }
    }

    var topCorner: CGFloat { self == .only || self == .first ? Box.corner : 0 }
    var bottomCorner: CGFloat { self == .only || self == .last ? Box.corner : 0 }
    var hasDivider: Bool { self == .first || self == .middle }
}

/// One box of list rows. `continues` leaves the box open for a row that the caller adds after these.
struct BoxRows<Item, ID: Hashable, Row: View>: View {
    let items: [Item]
    let id: KeyPath<Item, ID>
    var continues = false
    @ViewBuilder let row: (Item) -> Row

    var body: some View {
        let first = items.first?[keyPath: id], last = items.last?[keyPath: id]
        ForEach(items, id: id) { item in
            row(item).boxRow(BoxPart(isFirst: item[keyPath: id] == first, isLast: !continues && item[keyPath: id] == last))
        }
    }
}

extension BoxRows where Item: Identifiable, ID == Item.ID {
    init(items: [Item], continues: Bool = false, @ViewBuilder row: @escaping (Item) -> Row) {
        self.init(items: items, id: \.id, continues: continues, row: row)
    }
}

private struct BoxRowBackground: View {
    let part: BoxPart
    let gap: CGFloat

    var body: some View {
        UnevenRoundedRectangle(topLeadingRadius: part.topCorner, bottomLeadingRadius: part.bottomCorner,
                               bottomTrailingRadius: part.bottomCorner, topTrailingRadius: part.topCorner)
            .fill(Box.color)
            .overlay(alignment: .bottom) { if part.hasDivider { Divider().padding(.leading, Box.inset) } }
            .padding(.top, gap)
            .padding(.horizontal, Box.margin)
    }
}

extension View {
    /// A List whose rows draw their own boxes, because iOS has no setting for the corners of a grouped list.
    func boxList(bottom: CGFloat = Box.margin) -> some View {
        listStyle(.plain)
            .environment(\.defaultMinListRowHeight, 1)
            .contentMargins(.top, 8, for: .scrollContent)
            .contentMargins(.bottom, bottom, for: .scrollContent)
            .scrollContentBackground(.hidden)
            .background(Color(.systemGroupedBackground))
    }

    /// A row of a `boxList` that draws its part of the box.
    func boxRow(_ part: BoxPart, gap: CGFloat = 0) -> some View {
        listRowSeparator(.hidden)
            .listRowInsets(EdgeInsets(top: gap + Box.rowPadding, leading: Box.margin + Box.inset, bottom: Box.rowPadding, trailing: Box.margin + Box.inset))
            .listRowBackground(BoxRowBackground(part: part, gap: gap))
    }

    /// A row of a `boxList` without a box, as wide as the boxes.
    func bareRow(vertical: CGFloat = 4) -> some View {
        listRowSeparator(.hidden)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: vertical, leading: Box.margin, bottom: vertical, trailing: Box.margin))
    }

    /// The title above a box. An ordinary row, because the headers of a plain list stick to the top.
    func boxHeader() -> some View {
        padding(.horizontal, Box.inset).bareRow()
    }

    /// The note under a box.
    func boxFooter() -> some View {
        font(.body).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Box.inset).bareRow(vertical: 8)
    }

    /// The box around content that is not in a List.
    func boxSurface() -> some View {
        background(Box.color, in: RoundedRectangle(cornerRadius: Box.corner))
    }
}
