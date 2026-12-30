import Testing
import Foundation
import UIKit
@testable import mDNSShark

@Suite("Upgrade rows in Settings") struct UpgradeRowModelTests {
    private func trailing(_ offer: ToolkitOffer, status: String? = nil) -> [String?] {
        UpgradeRowModel.rows(toolkit: offer, tlsStatus: status, tlsFrom: "$3.00/month").map(\.trailing)
    }

    @Test func toolkitRowShowsPriceOrStatus() {
        #expect(trailing(.forSale(from: "$1.00/month")) == ["from $1.00/month", "from $3.00/month"])
        #expect(trailing(.included, status: "Subscribed") == ["Included", "Subscribed"])
        #expect(trailing(.subscribed).first == "Subscribed")
        #expect(trailing(.paymentIssue).first == "Payment issue")
    }

    @Test func toolkitHasNoRowWhileTheStoreLacksIt() {
        #expect(UpgradeRowModel.rows(toolkit: .unavailable, tlsStatus: nil, tlsFrom: nil).map(\.context) == [.tls])
    }

    @Test func proRowShowsStatusWhenSubscribed() {
        #expect(UpgradeRowModel.tlsStatus(hasAccess: true, ownsLifetime: false, state: .none, plan: .monthly) == "Subscribed")
        #expect(UpgradeRowModel.tlsStatus(hasAccess: true, ownsLifetime: true, state: .none, plan: nil) == "Lifetime")
        #expect(UpgradeRowModel.tlsStatus(hasAccess: false, ownsLifetime: false, state: .billingRetry, plan: .monthly) == "Payment issue")
        #expect(UpgradeRowModel.tlsStatus(hasAccess: false, ownsLifetime: false, state: .billingRetry, plan: .toolkitMonthly) == nil)
        #expect(UpgradeRowModel.tlsStatus(hasAccess: false, ownsLifetime: false, state: .expired, plan: .monthly) == nil)
    }
}

@Suite("Toolkit gates") struct ToolkitGateTests {
    @Test func onlyTextIsFree() {
        #expect(ExportFormat.allCases.filter { !$0.needsToolkit } == [.text])
        #expect(ExportFormat.devices.contains(.text))
        #expect(ExportFormat.report.contains(.text))
        #expect(ExportFormat.pdf.title(hasToolkit: false) == "PDF, Toolkit")
        #expect(ExportFormat.pdf.title(hasToolkit: true) == "PDF")
        #expect(ExportFormat.text.title(hasToolkit: false) == "Text")
    }

    /// Scans a minute apart, oldest first; each number is how many changes one found.
    private func history(_ changes: [Int]) -> [LANScanEntry] {
        changes.enumerated().map { index, count in
            let start = Date(timeIntervalSince1970: 1_800_000_000 + Double(index) * 60)
            let events = (0..<count).map { _ in LANChangeEvent(kind: .firstSeen, recordID: UUID(), name: "tv") }
            return LANScanEntry(startedAt: start, updatedAt: start, network: LANNetwork(subnet: "192.168.1.0/24"), bound: [], seen: [], snapshots: [:], events: events)
        }
    }

    @Test func onlyTheLatestScansChangesAreFree() {
        let entries = history([1, 0, 2, 3])
        let locked = ChangeHistoryAccess(entries: entries, hasToolkit: false)
        #expect(locked.shown.map(\.events.count) == [3])
        #expect(locked.lockedCount == 2)
        let unlocked = ChangeHistoryAccess(entries: entries, hasToolkit: true)
        #expect(unlocked.shown.map(\.events.count) == [3, 2, 1])
        #expect(unlocked.lockedCount == 0)
    }

    @Test func aQuietLatestScanDoesNotOpenAnEarlierOne() {
        let access = ChangeHistoryAccess(entries: history([2, 0]), hasToolkit: false)
        #expect(access.shown.isEmpty)
        #expect(access.lockedCount == 1)
    }

    @Test func nothingIsLockedWithoutHistory() {
        #expect(ChangeHistoryAccess(entries: [], hasToolkit: false).lockedCount == 0)
        #expect(ChangeHistoryAccess(entries: history([1]), hasToolkit: false).lockedCount == 0)
    }

    @Test @MainActor func onCompleteReceivesCompletedFlag() {
        var results: [Bool] = []
        let controller = ShareSheet.controller(items: ["x"]) { results.append($0) }
        controller.completionWithItemsHandler?(nil, false, nil, nil)
        controller.completionWithItemsHandler?(.copyToPasteboard, true, nil, nil)
        #expect(results == [false, true])
    }
}
