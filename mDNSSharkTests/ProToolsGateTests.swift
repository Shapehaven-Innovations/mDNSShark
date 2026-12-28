import Testing
import Foundation
import UIKit
@testable import mDNSShark

@Suite("Upgrade rows in Settings") struct UpgradeRowModelTests {
    private func trailing(_ state: ProToolsCardState, status: String? = nil) -> [String?] {
        UpgradeRowModel.rows(proTools: state, tlsStatus: status, tlsFrom: "$3.00/month").map(\.trailing)
    }

    @Test func proToolsRowShowsPriceWhenNotOwned() { #expect(trailing(.buy(price: "$7.00")) == ["$7.00", "from $3.00/month"]) }

    @Test func proToolsRowShowsIncludedForSubscriber() {
        #expect(trailing(.included, status: "Subscribed") == ["Included", "Subscribed"])
        #expect(trailing(.purchased).first == "Purchased")
    }

    @Test func proToolsHasNoRowWhileTheStoreLacksIt() {
        #expect(UpgradeRowModel.rows(proTools: .unavailable, tlsStatus: nil, tlsFrom: nil).map(\.context) == [.tls])
    }

    @Test func tlsRowShowsStatusWhenSubscribed() {
        #expect(UpgradeRowModel.tlsStatus(hasAccess: true, ownsLifetime: false, state: .none) == "Subscribed")
        #expect(UpgradeRowModel.tlsStatus(hasAccess: true, ownsLifetime: true, state: .none) == "Lifetime")
        #expect(UpgradeRowModel.tlsStatus(hasAccess: false, ownsLifetime: false, state: .billingRetry) == "Payment issue")
        #expect(UpgradeRowModel.tlsStatus(hasAccess: false, ownsLifetime: false, state: .expired) == nil)
    }
}

@Suite("Pro Tools gates") struct ProToolsGateTests {
    @Test func onlyTextIsFree() {
        #expect(ExportFormat.allCases.filter { !$0.needsProTools } == [.text])
        #expect(ExportFormat.devices.contains(.text))
        #expect(ExportFormat.report.contains(.text))
        #expect(ExportFormat.pdf.title(hasProTools: false) == "PDF, Pro Tools")
        #expect(ExportFormat.pdf.title(hasProTools: true) == "PDF")
        #expect(ExportFormat.text.title(hasProTools: false) == "Text")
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
        let locked = ChangeHistoryAccess(entries: entries, hasProTools: false)
        #expect(locked.shown.map(\.events.count) == [3])
        #expect(locked.lockedCount == 2)
        let unlocked = ChangeHistoryAccess(entries: entries, hasProTools: true)
        #expect(unlocked.shown.map(\.events.count) == [3, 2, 1])
        #expect(unlocked.lockedCount == 0)
    }

    @Test func aQuietLatestScanDoesNotOpenAnEarlierOne() {
        let access = ChangeHistoryAccess(entries: history([2, 0]), hasProTools: false)
        #expect(access.shown.isEmpty)
        #expect(access.lockedCount == 1)
    }

    @Test func nothingIsLockedWithoutHistory() {
        #expect(ChangeHistoryAccess(entries: [], hasProTools: false).lockedCount == 0)
        #expect(ChangeHistoryAccess(entries: history([1]), hasProTools: false).lockedCount == 0)
    }

    @Test @MainActor func onCompleteReceivesCompletedFlag() {
        var results: [Bool] = []
        let controller = ShareSheet.controller(items: ["x"]) { results.append($0) }
        controller.completionWithItemsHandler?(nil, false, nil, nil)
        controller.completionWithItemsHandler?(.copyToPasteboard, true, nil, nil)
        #expect(results == [false, true])
    }
}
