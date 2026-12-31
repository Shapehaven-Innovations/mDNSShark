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
        let built = try await rowsBuilt { rows in List { BoxSection("Rows") { rows } }.boxList() }
        #expect(!built.isEmpty)
        #expect(built.count < 300)
        // The same count sees every row of a stack that builds them all, so a section that did would fail above.
        #expect(try await rowsBuilt { rows in ScrollView { VStack { rows } } }.count == 3000)
    }

    /// Lays 3000 rows out in a window behind the app's own, so nothing shows on the phone, and returns those that were built.
    @MainActor private func rowsBuilt(_ content: (ForEach<Range<Int>, Int, CountedRow>) -> some View) async throws -> Set<Int> {
        let counter = RowCounter()
        let host = UIHostingController(rootView: content(ForEach(0..<3000, id: \.self) { CountedRow(index: $0, counter: counter) }))
        let scene = try #require(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .normal - 1
        window.rootViewController = host
        window.isHidden = false
        defer { window.isHidden = true }
        for _ in 0..<30 where counter.built.isEmpty { try await Task.sleep(for: .milliseconds(100)) }
        try await Task.sleep(for: .milliseconds(500))
        return counter.built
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
