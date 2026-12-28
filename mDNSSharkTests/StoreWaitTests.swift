import Testing
import Foundation
@testable import mDNSShark

/// A store that never answers must not leave the paywall loading forever.
@MainActor
@Suite("Waiting for the store", .timeLimit(.minutes(1)))
struct StoreWaitTests {
    @Test func anAnswerThatNeverComesEndsAtTheLimit() async {
        let finished = await PurchaseManager.wait(atMost: .milliseconds(100)) {
            // Ignores cancellation, as a stuck store request can.
            await withCheckedContinuation { (_: CheckedContinuation<Void, Never>) in }
        }
        #expect(!finished)
    }

    @Test func aQuickAnswerDoesNotWaitForTheLimit() async {
        let start = ContinuousClock.now
        let finished = await PurchaseManager.wait(atMost: .seconds(30)) {}
        #expect(finished)
        #expect(ContinuousClock.now - start < .seconds(10))
    }
}
