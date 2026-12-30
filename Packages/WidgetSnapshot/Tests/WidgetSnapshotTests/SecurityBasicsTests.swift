import Testing
import Foundation
@testable import WidgetSnapshot

@Suite("Security basics")
struct SecurityBasicsTests {
    let t = Date(timeIntervalSince1970: 3_000_000)
    func c(_ s: Int, _ w: Int, _ cr: Int, _ p: Int) -> StatusCounts {
        StatusCounts(total: s + w + cr + p, secure: s, warning: w, critical: cr, pending: p)
    }

    @Test("No warnings needs a secure device, no warnings and nothing pending")
    func allClearNeedsSecure() {
        #expect(c(2, 0, 0, 0).isAllClear)
        #expect(!c(4, 0, 0, 1).isAllClear)
        #expect(!c(4, 1, 0, 0).isAllClear)
        #expect(!StatusCounts.zero.isAllClear)
    }

    @Test("verdicts follow warnings, then pending, then secure")
    func verdicts() {
        #expect(StatusCounts.zero.securityVerdict == .noDevices)
        #expect(c(9, 2, 1, 0).securityVerdict == .issues(3))
        #expect(c(9, 0, 1, 2).securityVerdict == .issues(1))
        #expect(c(9, 0, 0, 2).securityVerdict == .checking(pending: 2))
        #expect(c(12, 0, 0, 0).securityVerdict == .allClear)
    }

    @Test("a scan that checked nothing is never No warnings")
    func notChecked() {
        let none = StatusCounts(total: 4, secure: 0, warning: 0, critical: 0, pending: 0, notChecked: 4)
        #expect(none.securityVerdict != .allClear)
        #expect(SecurityAccessoryModel.inlineText(none, stale: false) == "Not checked")
        #expect(none.securityVerdict.hero == .title("Not checked"))
        #expect(none.securityVerdict.stateSymbol(isStale: false) == "questionmark.circle")
        #expect(SnapshotFormatting.securityAccessibilityLabel(counts: none, scannedAt: t, now: t, isStale: false, isScanRunning: false)
                == "Not checked. 0 no warnings, 4 not checked, scanned just now")
        #expect(SnapshotFormatting.statusPhrases(none).last == "4 not checked")
        let some = StatusCounts(total: 4, secure: 1, warning: 0, critical: 0, pending: 0, notChecked: 3)
        #expect(some.securityVerdict == .allClear)
    }

    @Test("accepted findings are never No warnings")
    func accepted() {
        let counts = StatusCounts(total: 3, secure: 2, warning: 0, critical: 0, pending: 0, accepted: 1)
        #expect(counts.securityVerdict == .accepted(1) && counts.securityVerdict.hero == .count(0, unit: "warnings"))
        #expect(SecurityAccessoryModel.inlineText(counts, stale: false) == "0 warnings, 1 accepted")
        #expect(SnapshotFormatting.securityAccessibilityLabel(counts: counts, scannedAt: t, now: t, isStale: false, isScanRunning: false)
                == "0 warnings. 2 no warnings, 1 accepted, scanned just now")
        let open = StatusCounts(total: 2, secure: 0, warning: 1, critical: 0, pending: 0, accepted: 1)
        #expect(open.securityVerdict == .issues(1))
    }

    @Test("counts saved before not checked existed still load")
    func oldCounts() throws {
        let old = Data(#"{"total":3,"secure":2,"warning":1,"critical":0,"pending":0}"#.utf8)
        #expect(try JSONDecoder().decode(StatusCounts.self, from: old) == StatusCounts(total: 3, secure: 2, warning: 1, critical: 0, pending: 0))
    }

    @Test("worst kind ranks critical, warning, pending, secure")
    func worst() {
        #expect(c(9, 2, 1, 0).worstKind == .critical)
        #expect(c(9, 2, 0, 1).worstKind == .warning)
        #expect(c(9, 0, 0, 2).worstKind == .pending)
        #expect(c(9, 0, 0, 0).worstKind == .secure)
        #expect(StatusCounts.zero.worstKind == nil)
    }

    @Test("legend keeps three kinds with zeros and adds pending only when present")
    func legend() {
        #expect(c(9, 0, 1, 0).legend == [.init(kind: .secure, count: 9), .init(kind: .warning, count: 0),
                                            .init(kind: .critical, count: 1)])
        #expect(c(9, 0, 0, 2).legend.last == .init(kind: .pending, count: 2))
    }

    @Test("short age", arguments: [(0.0, "just now"), (59, "just now"), (120, "2 min ago"), (3600, "1 hr ago"), (172_800, "2 d ago")])
    func shortAge(seconds: Double, text: String) {
        #expect(SnapshotFormatting.shortAge(since: t, now: t.addingTimeInterval(seconds)) == text)
    }

    @Test("warning phrase is singular only for one")
    func issuePhrase() {
        #expect(SnapshotFormatting.issuePhrase(0) == "0 warnings")
        #expect(SnapshotFormatting.issuePhrase(1) == "1 warning")
        #expect(SnapshotFormatting.issuePhrase(3) == "3 warnings")
    }

    @Test("the security link opens the Security tab")
    func link() { #expect(WidgetLink.securityTab.absoluteString == "mdnsshark://tab/security") }

    @Test("shared label for every verdict, with stale prefix and running suffix")
    func label() {
        func l(_ counts: StatusCounts, stale: Bool = false, running: Bool = false) -> String {
            SnapshotFormatting.securityAccessibilityLabel(counts: counts, scannedAt: t, now: t.addingTimeInterval(120),
                                                          isStale: stale, isScanRunning: running)
        }
        #expect(l(c(9, 2, 1, 0)) == "3 warnings: 1 critical, 2 warning. 9 no warnings, scanned 2 minutes ago")
        #expect(l(c(12, 0, 0, 0)) == "No warnings. 12 no warnings, scanned 2 minutes ago")
        #expect(l(c(9, 0, 0, 2)) == "0 warnings, 2 still being checked. 9 no warnings, 2 pending, scanned 2 minutes ago")
        #expect(l(.zero) == "No devices found, scanned 2 minutes ago")
        #expect(l(c(9, 2, 1, 0), stale: true, running: true).hasPrefix("Out of date. 3 warnings"))
        #expect(l(c(9, 2, 1, 0), stale: true, running: true).hasSuffix("scanned 2 minutes ago, scan running"))
    }
}
