// mDNSShark/DesignSystem/InfoCircle.swift
import SwiftUI

/// The title of a box with a quiet circle at its end that opens notes about it.
struct InfoTitle: MarksOwnHeading {
    let title: String
    /// Short sentences, one line each. Without any there is no circle.
    let points: [String]

    init(_ title: String, points: [String]) {
        self.title = title
        self.points = points
    }

    var body: some View {
        HStack(spacing: 8) {
            Text(title).frame(maxWidth: .infinity, alignment: .leading).accessibilityAddTraits(.isHeader)
            if !points.isEmpty { InfoCircle(title: title, points: points) }
        }
    }
}

struct InfoCircle: View {
    let title: String
    let points: [String]
    @State private var isShown = false

    var body: some View {
        Button { isShown = true } label: {
            Image(systemName: "info.circle").font(.body).foregroundStyle(Color.secondary).tapTarget()
        }
        .buttonStyle(.borderless)
        // The tap area is larger than the title's line, and the symbol ends where the values below it end.
        .padding(.vertical, -10).padding(.trailing, -12)
        .accessibilityLabel("About \(title)")
        .sheet(isPresented: $isShown) {
            NoteSheet(title: title) {
                ForEach(Array(points.enumerated()), id: \.offset) { index, point in
                    if index > 0 { Divider() }
                    Text(verbatim: point).fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .onLinkArrival { isShown = false }
    }
}

/// A sheet as tall as its content, under a title.
struct NoteSheet<Content: View>: View {
    @State private var height: CGFloat = 280
    let title: String
    @ViewBuilder let content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text(verbatim: title).font(.headline).accessibilityAddTraits(.isHeader)
                content
            }
            .font(.body)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 24).padding(.top, 28).padding(.bottom, 16)
            .background(GeometryReader { area in
                Color.clear.onAppear { height = area.size.height }.onChange(of: area.size.height) { _, new in height = new }
            })
        }
        .scrollBounceBehavior(.basedOnSize)
        .presentationDetents([.height(height)])
        .presentationDragIndicator(.visible)
        // A short sheet is see-through by default, so its text would sit on the rows behind it.
        .presentationBackground(Box.color)
    }
}
