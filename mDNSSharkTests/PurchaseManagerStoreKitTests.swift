import Testing
import Foundation
import StoreKit
import StoreKitTest
@testable import mDNSShark

/// Drives the real PurchaseManager through a local StoreKit session, so buying, refunds, expiry and approval run as in the app.
@MainActor
@Suite("PurchaseManager with a StoreKit session", .serialized, .timeLimit(.minutes(1)))
struct PurchaseManagerStoreKitTests {
    private final class BundleMarker {}

    private let purchase = PurchaseManager.shared
    private let session: SKTestSession

    init() async throws {
        let url = try #require(Bundle(for: BundleMarker.self).url(forResource: "Configuration", withExtension: "storekit"))
        session = try SKTestSession(contentsOf: url)
        session.resetToDefaultState()
        session.disableDialogs = true
        session.clearTransactions()
        // The manager is shared and remembers purchases on disk, so every test starts from a signed-out state.
        // On a phone the previous test's purchase can still arrive after the reset, so this repeats until it stays away.
        var clean = 0
        for _ in 0..<50 where clean < 3 {
            SharedSettings.tlsSubscriptionExpiry = nil
            ProToolsPersistence.isOwned = false
            await purchase.refreshEntitlements()
            clean = purchase.hasProTools || purchase.activePlan != nil ? 0 : clean + 1
            try await Task.sleep(for: .milliseconds(100))
        }
        purchase.lastError = nil
        purchase.pendingMessage = nil
        await purchase.loadProducts(reportErrors: false)
        try #require(purchase.productsLoaded, "StoreKit returned no products for the test session")
        try #require(!purchase.hasProTools)
    }

    private func waitUntil(_ condition: () -> Bool) async -> Bool {
        let deadline = Date().addingTimeInterval(15)
        while Date() < deadline {
            if condition() { return true }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return condition()
    }

    private func transaction(_ productID: String) throws -> SKTestTransaction {
        try #require(session.allTransactions().last { $0.productIdentifier == productID })
    }

    @Test func pricesComeFromTheStore() throws {
        #expect(purchase.proToolsDisplayPrice != nil)
        #expect(purchase.trialText(for: .yearly) == "7-day free trial")
        #expect(purchase.trialText(for: .monthly) == "3-day free trial")
        #expect(purchase.lowestBilledText == "\(try #require(purchase.displayPrice(for: .monthly)))/month")
    }

    @Test func lifetimeBuyGrantsAccessAndRefundClearsIt() async throws {
        await purchase.buy(.lifetime)
        #expect(purchase.ownsLifetime)
        #expect(purchase.hasProTools)
        #expect(!purchase.proToolsOwned)
        #expect(purchase.proToolsCardState == .included)
        try session.refundTransaction(identifier: transaction(TLSInspectionProduct.lifetime).identifier)
        #expect(await waitUntil { !purchase.hasAccess })
        #expect(!purchase.hasProTools)
    }

    @Test func proToolsBuyAndRefund() async throws {
        await purchase.buyProTools()
        #expect(purchase.proToolsOwned)
        #expect(purchase.hasProTools)
        #expect(!purchase.hasAccess)
        #expect(SharedSettings.tlsSubscriptionExpiry == nil)
        // The tunnel extension reads the shared suite; Pro Tools must never reach it.
        #expect(SharedSettings.suite.object(forKey: ProToolsPersistence.key) == nil)
        try session.refundTransaction(identifier: transaction(ProToolsProduct.id).identifier)
        #expect(await waitUntil { !purchase.hasProTools })
        #expect(!ProToolsPersistence.isOwned)
    }

    @Test func monthlyIncludesProToolsUntilItExpires() async throws {
        await purchase.buy(.monthly)
        #expect(purchase.hasProTools)
        #expect(!purchase.proToolsOwned)
        try session.expireSubscription(productIdentifier: TLSInspectionProduct.monthly)
        // An expiry sends no transaction; the app reads it on the next foreground. Paid time already granted stays until its date.
        // StoreKit's own list can still hold the plan for a moment, so read it until it is gone.
        let deadline = Date().addingTimeInterval(15)
        repeat {
            SharedSettings.tlsSubscriptionExpiry = nil
            await purchase.refreshEntitlements()
            if !purchase.hasAccess { break }
            try await Task.sleep(for: .milliseconds(200))
        } while Date() < deadline
        #expect(!purchase.hasAccess)
        #expect(!purchase.hasProTools)
    }

    @Test func aRefundedProToolsKeepsWorkingWithATLSPlan() async throws {
        await purchase.buyProTools()
        await purchase.buy(.monthly)
        try session.refundTransaction(identifier: transaction(ProToolsProduct.id).identifier)
        #expect(await waitUntil { !purchase.proToolsOwned })
        #expect(purchase.hasProTools)
    }

    @Test func askToBuyPendingThenApproveGrantsAccess() async throws {
        session.askToBuyEnabled = true
        await purchase.buyProTools()
        #expect(purchase.pendingMessage != nil)
        #expect(purchase.lastError == nil)
        #expect(!purchase.hasProTools)
        try session.approveAskToBuyTransaction(identifier: transaction(ProToolsProduct.id).identifier)
        #expect(await waitUntil { purchase.hasProTools })
    }

    @Test func askToBuyDeclineLeavesNoPendingState() async throws {
        session.askToBuyEnabled = true
        await purchase.buyProTools()
        try session.declineAskToBuyTransaction(identifier: transaction(ProToolsProduct.id).identifier)
        await purchase.refreshEntitlements()
        #expect(!purchase.hasProTools)
        #expect(!ProToolsPersistence.isOwned)
        #expect(purchase.lastError == nil)
        guard case .buy = purchase.proToolsCardState else { Issue.record("Pro Tools must stay for sale"); return }
    }

    @Test func aStoredPurchaseSurvivesAnEmptyEntitlementList() async {
        ProToolsPersistence.isOwned = true
        await purchase.refreshEntitlements()
        #expect(purchase.hasProTools)
        ProToolsPersistence.isOwned = false
        await purchase.refreshEntitlements()
        #expect(!purchase.hasProTools)
    }

    @Test func subscriberSeesTheirOwnPrice() async throws {
        await purchase.buy(.monthly)
        #expect(await waitUntil { purchase.activePlan == .monthly })
        let display = try #require(purchase.product(for: .monthly))
        // The local configuration cannot keep an old price, so here both are the same amount. The iOS 17.5 test store gives
        // no renewal price during a trial; the paywall then shows the store's price. An old price needs a real subscriber.
        let own = purchase.currentPlanPrice
        #expect(own == nil || own?.amount == display.price)
        #expect(PaywallPricing.currentPlanPrice(own: own, displayPrice: display.displayPrice) != nil)
    }
}
