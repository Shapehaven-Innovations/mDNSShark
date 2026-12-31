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

/// A box title that holds more than its heading, such as a button, and marks the heading itself.
protocol MarksOwnHeading: View {}

/// A titled box in a `boxList` for rows of different kinds, used like `Section`.
struct BoxSection<Content: View, Header: View, Footer: View>: View {
    @ViewBuilder let content: Content
    @ViewBuilder let header: Header
    @ViewBuilder let footer: Footer

    var body: some View {
        header.font(.body.weight(.semibold))
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .accessibilityAddTraits(Header.self is any MarksOwnHeading.Type ? [] : .isHeader)
            .boxHeader()
        // Reads the rows one by one to round the first and the last; `Group(subviews:)` needs iOS 18.
        _VariadicView.Tree(BoxSectionRows(gap: Header.self == EmptyView.self ? Box.gap : 0)) { content }
        footer.boxFooter()
    }
}

extension BoxSection where Header == EmptyView {
    init(@ViewBuilder content: () -> Content, @ViewBuilder footer: () -> Footer) {
        self.init(content: content, header: { EmptyView() }, footer: footer)
    }
}

extension BoxSection where Footer == EmptyView {
    init(@ViewBuilder content: () -> Content, @ViewBuilder header: () -> Header) {
        self.init(content: content, header: header, footer: { EmptyView() })
    }
}

extension BoxSection where Header == EmptyView, Footer == EmptyView {
    init(@ViewBuilder content: () -> Content) {
        self.init(content: content, header: { EmptyView() }, footer: { EmptyView() })
    }
}

extension BoxSection where Header == Text, Footer == EmptyView {
    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.init(content: content, header: { Text(title) }, footer: { EmptyView() })
    }
}

private struct BoxSectionRows: _VariadicView_MultiViewRoot {
    let gap: CGFloat

    func body(children: _VariadicView.Children) -> some View {
        let first = children.first?.id, last = children.last?.id
        ForEach(children) { child in
            let isTight = child[TightRow.self]
            child
                .frame(maxWidth: .infinity, minHeight: isTight ? nil : 24, alignment: .leading)
                .boxRow(BoxPart(isFirst: child.id == first, isLast: child.id == last), gap: child.id == first ? gap : 0, isTight: isTight)
        }
    }
}

private struct BoxActionColor: ViewModifier {
    @Environment(\.isEnabled) private var isEnabled

    func body(content: Content) -> some View { content.foregroundStyle(isEnabled ? AppColors.infoText : Color.secondary) }
}

private struct TightRow: _ViewTraitKey {
    static let defaultValue = false
}

/// A row of a `BoxSection` that shows more rows below it when tapped. `DisclosureGroup` would give each of them its own box.
struct FoldRow<Label: View, Content: View>: View {
    @State private var isOpen = false
    @ViewBuilder let content: Content
    @ViewBuilder let label: Label

    var body: some View {
        Button { withAnimation { isOpen.toggle() } } label: {
            HStack(spacing: 8) {
                label.frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: isOpen ? "chevron.down" : "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(AppColors.infoText)
                    .accessibilityHidden(true)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityValue(isOpen ? "Expanded" : "Collapsed")
        if isOpen { content }
    }
}

extension FoldRow where Label == Text {
    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.init(content: content, label: { Text(title) })
    }
}

private struct BoxRowBackground: View {
    let part: BoxPart
    let gap: CGFloat
    let showsDivider: Bool

    var body: some View {
        UnevenRoundedRectangle(topLeadingRadius: part.topCorner, bottomLeadingRadius: part.bottomCorner,
                               bottomTrailingRadius: part.bottomCorner, topTrailingRadius: part.topCorner)
            .fill(Box.color)
            .overlay(alignment: .bottom) { if showsDivider, part.hasDivider { Divider().padding(.leading, Box.inset) } }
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
    func boxRow(_ part: BoxPart, gap: CGFloat = 0, isTight: Bool = false) -> some View {
        let top = isTight && part.topCorner == 0 ? 0 : Box.rowPadding, bottom = isTight && part.bottomCorner == 0 ? 0 : Box.rowPadding
        return listRowSeparator(.hidden)
            .listRowInsets(EdgeInsets(top: gap + top, leading: Box.margin + Box.inset, bottom: bottom, trailing: Box.margin + Box.inset))
            .listRowBackground(BoxRowBackground(part: part, gap: gap, showsDivider: !isTight))
    }

    /// The colour of a button that is a row. Grouped lists tint these by themselves, plain ones do not.
    func boxAction() -> some View { modifier(BoxActionColor()) }

    /// In a `BoxSection`: joins this row to the next, for one text that is split over rows.
    func tightBoxRow() -> some View { _trait(TightRow.self, true) }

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
