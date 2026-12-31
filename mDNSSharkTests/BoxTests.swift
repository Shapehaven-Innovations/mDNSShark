// mDNSSharkTests/BoxTests.swift
import SwiftUI
import Testing
@testable import mDNSShark

struct BoxTests {
    @Test func aRowRoundsOnlyTheEndsOfItsBox() {
        #expect(BoxPart(isFirst: true, isLast: true) == .only)
        #expect(BoxPart(isFirst: true, isLast: false) == .first)
        #expect(BoxPart(isFirst: false, isLast: false) == .middle)
        #expect(BoxPart(isFirst: false, isLast: true) == .last)
        #expect(BoxPart.first.topCorner == mDNSShark.Box.corner && BoxPart.first.bottomCorner == 0)
        #expect(BoxPart.last.topCorner == 0 && BoxPart.last.bottomCorner == mDNSShark.Box.corner)
    }

    @Test func aDividerFollowsEveryRowButTheLast() {
        #expect(BoxPart.first.hasDivider && BoxPart.middle.hasDivider)
        #expect(!BoxPart.last.hasDivider && !BoxPart.only.hasDivider)
    }

    /// A reply body can have thousands of rows, so a section must build only those near the screen.
    @MainActor @Test func aLongSectionBuildsOnlyTheRowsNearTheScreen() async throws {
        let counter = RowCounter()
        let host = UIHostingController(rootView: List {
            BoxSection("Rows") { ForEach(0..<3000, id: \.self) { CountedRow(index: $0, counter: counter) } }
        }.boxList())
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.rootViewController = host
        window.isHidden = false
        defer { window.isHidden = true }
        for _ in 0..<30 where counter.built.isEmpty { try await Task.sleep(for: .milliseconds(100)) }
        try await Task.sleep(for: .milliseconds(500))
        #expect(!counter.built.isEmpty)
        #expect(counter.built.count < 300)
    }
}

@MainActor private final class RowCounter { var built: Set<Int> = [] }

private struct CountedRow: View {
    let index: Int
    let counter: RowCounter

    var body: some View {
        counter.built.insert(index)
        return Text(verbatim: "Row \(index)")
    }
}
