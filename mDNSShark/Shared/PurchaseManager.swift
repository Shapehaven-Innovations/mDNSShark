// mDNSShark/Shared/PurchaseManager.swift
// Add to the mDNSShark app target only (TLS Inspection purchase gate is a UI concern;
// the PacketTunnel extension reads the resulting SharedSettings.tlsAccessGranted value instead).
import Foundation
import StoreKit
import os

enum TLSInspectionProduct {
    /// Auto-renewable subscription with a free introductory trial configured in App Store Connect.
    static let monthly  = "beta.mDNSShark.tlsInspection.monthly"
    /// Auto-renewable, same subscription group as monthly (ranked above it), free introductory trial.
    static let yearly   = "beta.mDNSShark.tlsInspection.yearly"
    /// Non-consumable one-time purchase; no trial.
    static let lifetime = "beta.mDNSShark.tlsInspection.lifetime"
    static let all: [String] = [monthly, yearly, lifetime]
    static let subscriptions: [String] = [monthly, yearly]
}

/// Auto-renewable, in the same subscription group as Pro and ranked below it, so moving to Pro replaces Toolkit. No trial.
enum ToolkitProduct {
    static let monthly = "beta.mDNSShark.toolkit.monthly"
    static let yearly = "beta.mDNSShark.toolkit.yearly"
    static let all: [String] = [monthly, yearly]
}

// Every StoreKit outcome is logged so a "tapped the button and nothing happened"
// report can be pinned to a branch from the Xcode console (filter: "Purchase").
// `.userCancelled` is (correctly) silent in the UI, but Xcode's local StoreKit
// Testing on iOS 26.3+ runtimes has a known regression where purchase() returns
// `.userCancelled` immediately with no sheet (Apple forums 820991 / 826364,
// FB22774836), which is indistinguishable from a real cancel without this log.
private let logger = Logger(subsystem: "com.mDNSShark", category: "Purchase")

enum SubscriptionUIState: Equatable {
    case none
    case active(renews: Date)
    case cancelled(expires: Date)
    case billingRetry
    case expired
}

@MainActor
final class PurchaseManager: ObservableObject {
    static let shared = PurchaseManager()

    // Seeded from the last known StoreKit result (written by publish below) so a
    // relaunch shows the correct gate immediately instead of flashing the paywall
    // while Transaction.currentEntitlements resolves.
    @Published private(set) var expiry: Date? = SharedSettings.tlsSubscriptionExpiry
    @Published private(set) var subscriptionState: SubscriptionUIState = .none
    @Published private(set) var trialEligible = false
    @Published private(set) var productsLoaded = false
    /// True while the published expiry is the lifetime purchase's far-future date.
    @Published private(set) var ownsLifetime = SharedSettings.tlsSubscriptionExpiry == .distantFuture
    /// The plan the user is on, for the paywall's "Current plan" marker: lifetime when
    /// owned, else the subscribed (or cancelled but still paid) group product. Nil while
    /// in billing retry, expired, or never subscribed. Seeded with lifetime from the
    /// persisted expiry so a relaunch marks it before StoreKit answers.
    @Published private(set) var activePlan: Plan? = SharedSettings.tlsSubscriptionExpiry == .distantFuture ? .lifetime : nil
    /// The plan the group's status is about, also while a payment fails, when `activePlan` is nil.
    @Published private(set) var subscriptionPlan: Plan?
    /// The plan the next renewal starts, another one than `subscriptionPlan` after a scheduled change.
    @Published private(set) var renewalPlan: Plan?
    /// End of a Toolkit subscription. Gates ask `hasToolkit`, which also counts a Pro plan.
    @Published private(set) var toolkitExpiry: Date? = ToolkitPersistence.expiry
    /// What the subscriber pays for the plan they are on; the store's display price is the one for new buyers.
    @Published private(set) var currentPlanPrice: SubscriberPrice?
    /// What the next renewal costs, which is another plan's price after a switch that has not started yet.
    @Published private(set) var renewalPrice: SubscriberPrice?
    @Published var lastError: String?
    /// Set once when a purchase waits for approval. Apple never reports a declined request, so nothing else shows it.
    @Published var pendingMessage: String?
    /// The Packets tab's paywall card was hidden. Held here, not in the view, because
    /// the tab view is recreated on every tab switch; persisted so it never returns.
    @Published var paywallCardDismissed = PaywallCardDismissal().isDismissed {
        didSet { PaywallCardDismissal().isDismissed = paywallCardDismissed }
    }

    /// Everything for sale. The first three are Pro; all subscriptions share one group.
    enum Plan: CaseIterable {
        case yearly, monthly, lifetime, toolkitYearly, toolkitMonthly

        static let pro: [Plan] = [.yearly, .monthly, .lifetime]
        static let toolkit: [Plan] = [.toolkitYearly, .toolkitMonthly]

        var isToolkit: Bool { Self.toolkit.contains(self) }
        var isYearly: Bool { self == .yearly || self == .toolkitYearly }

        var productID: String {
            switch self {
            case .yearly:   return TLSInspectionProduct.yearly
            case .monthly:  return TLSInspectionProduct.monthly
            case .lifetime: return TLSInspectionProduct.lifetime
            case .toolkitYearly:  return ToolkitProduct.yearly
            case .toolkitMonthly: return ToolkitProduct.monthly
            }
        }

        /// The plan selling this product; nil for an unknown product id.
        init?(productID: String) {
            guard let plan = Plan.allCases.first(where: { $0.productID == productID }) else { return nil }
            self = plan
        }
    }

    var hasAccess: Bool {
        expiry.map { $0 > Date() } ?? false
    }

    var hasToolkit: Bool {
        ToolkitEntitlement.hasAccess(toolkitExpiry: toolkitExpiry, tlsExpiry: expiry, now: Date())
    }

    private var products: [String: Product] = [:]
    private var updateListenerTask: Task<Void, Never>?

    private init() {
        updateListenerTask = Task { [weak self] in
            for await result in Transaction.updates {
                await self?.handle(result)
            }
        }
        Task { [weak self] in
            // Preload is best-effort: a failure here must not set lastError.
            // SettingsView's Store Error alert is driven by `lastError != nil`,
            // so a launch-time failure would pop an out-of-context alert the
            // first time Settings opens. purchase() re-fetches on demand and
            // reports its own errors.
            await self?.loadProducts(reportErrors: false)
            await self?.reconcileOwnership()
            await self?.refreshEntitlements()
        }
    }

    deinit { updateListenerTask?.cancel() }

    /// Returns after `limit` even when the store never answers. The fetch keeps running, and a late answer still fills the prices.
    func loadProducts(reportErrors: Bool, waitingAtMost limit: Duration) async {
        await Self.wait(atMost: limit) { [weak self] in await self?.loadProducts(reportErrors: reportErrors) }
    }

    /// False when `limit` passed first. A task group would wait for the operation, which may ignore cancellation.
    @discardableResult
    static func wait(atMost limit: Duration, for operation: @escaping @MainActor () async -> Void) async -> Bool {
        await withCheckedContinuation { continuation in
            var waiting = true
            func finish(_ completed: Bool) {
                guard waiting else { return }
                waiting = false
                continuation.resume(returning: completed)
            }
            let timer = Task { @MainActor in
                try? await Task.sleep(for: limit)
                finish(false)
            }
            Task { @MainActor in
                await operation()
                finish(true)
                timer.cancel()
            }
        }
    }

    func loadProducts(reportErrors: Bool = true) async {
        // Fetch only what is still missing rather than skipping when the cache is non-empty.
        let missing = (TLSInspectionProduct.all + ToolkitProduct.all).filter { products[$0] == nil }
        guard !missing.isEmpty else { return }
        do {
            let fetched = try await Product.products(for: missing)
            for p in fetched { products[p.id] = p }
            let stillMissing = missing.filter { products[$0] == nil }
            logger.info("loadProducts: fetched \(fetched.map(\.id)) missing \(stillMissing)")
            if !stillMissing.isEmpty {
                // Product.products(for:) omits unknown IDs silently rather than
                // throwing. In StoreKit Testing this means the .storekit file
                // isn't active for this run or doesn't define the ID; in the
                // sandbox it means the ID isn't in App Store Connect or isn't
                // attached to the app version.
                logger.error("loadProducts: StoreKit returned no product for \(stillMissing); check the scheme's StoreKit Configuration is active for this run destination")
            }
            // True only when all three Pro plans loaded; the paywall gates each plan on its own
            // product and uses this only to decide whether to fetch the missing ones again.
            // Assigned only when something changed: a product the store does not have is asked for
            // every time, and a needless publish can cancel a sheet that is opening.
            let loaded = TLSInspectionProduct.all.allSatisfy { products[$0] != nil }
            if !fetched.isEmpty || productsLoaded != loaded { productsLoaded = loaded }
            // Eligibility is otherwise only computed in refreshEntitlements, which can
            // run before products exist and leave the gate hiding a trial Apple will offer.
            // All subscriptions share a group, so any product answers for all.
            if let sub = groupSubscription {
                let eligible = await sub.isEligibleForIntroOffer
                if trialEligible != eligible { trialEligible = eligible }
            }
        } catch {
            logger.error("loadProducts: \(error.localizedDescription) (\(String(describing: error)))")
            if reportErrors { lastError = error.localizedDescription }
        }
    }

    /// Any loaded product of the subscription group; eligibility and
    /// status are per group, so it does not matter which one answers.
    private var groupSubscription: Product.SubscriptionInfo? {
        (TLSInspectionProduct.subscriptions + ToolkitProduct.all).lazy.compactMap { self.products[$0]?.subscription }.first
    }

    // MARK: - Display strings (always from the Store, never hardcoded)

    func product(for plan: Plan) -> Product? { products[plan.productID] }

    func displayPrice(for plan: Plan) -> String? { product(for: plan)?.displayPrice }

    var toolkitOffer: ToolkitOffer {
        PaywallPricing.toolkitOffer(hasTLS: hasAccess, subscribed: hasToolkit,
                                    paymentIssue: subscriptionPlan?.isToolkit == true && subscriptionState == .billingRetry,
                                    from: lowestBilledText(in: Plan.toolkit))
    }

    /// e.g. "3-day free trial" from the plan's own introductory offer; nil for lifetime
    /// (no trial) and when this Apple ID is no longer eligible for the group's intro offer.
    func trialText(for plan: Plan) -> String? {
        guard plan != .lifetime, trialEligible else { return nil }
        return Self.freeTrialText(product(for: plan))
    }

    /// Yearly plans only: the Store price spread over 12 months, in the Store's currency format.
    func perMonthText(for plan: Plan) -> String? {
        guard plan.isYearly, let yearly = product(for: plan) else { return nil }
        return PaywallPricing.monthlyEquivalent(ofYearly: yearly.price).formatted(yearly.priceFormatStyle)
    }

    /// Billing period from the Store, e.g. "month" or "year"; nil for lifetime.
    func periodText(for plan: Plan) -> String? {
        guard let period = product(for: plan)?.subscription?.subscriptionPeriod else { return nil }
        let unit: String
        switch period.unit {
        case .day:   unit = "day"
        case .week:  unit = "week"
        case .month: unit = "month"
        case .year:  unit = "year"
        @unknown default: return nil
        }
        return period.value == 1 ? unit : "\(period.value) \(unit)s"
    }

    /// The lowest amount a subscription among `plans` bills, with its period (3.1.2), for "from ..." in Settings and on the paywall.
    func lowestBilledText(in plans: [Plan]) -> String? {
        let loaded = plans.filter { $0 != .lifetime }.compactMap { plan in product(for: plan).map { (plan, $0.price) } }
        guard let plan = loaded.min(by: { $0.1 < $1.1 })?.0 else { return nil }
        return PaywallPricing.billedText(price: displayPrice(for: plan), period: periodText(for: plan))
    }

    /// e.g. "3-day free trial"; nil unless the product has a free-trial introductory offer.
    private static func freeTrialText(_ product: Product?) -> String? {
        guard let offer = product?.subscription?.introductoryOffer,
              offer.paymentMode == .freeTrial else { return nil }
        return freeTrialText(value: offer.period.value, unit: offer.period.unit, periodCount: offer.periodCount)
    }

    /// Weeks are shown in days, so a one-week trial and a 3-day trial read in the same unit.
    static func freeTrialText(value: Int, unit: Product.SubscriptionPeriod.Unit, periodCount: Int) -> String? {
        let n = value * periodCount
        switch unit {
        case .day:   return "\(n)-day free trial"
        case .week:  return "\(n * 7)-day free trial"
        case .month: return "\(n)-month free trial"
        case .year:  return "\(n)-year free trial"
        @unknown default: return nil
        }
    }

    // MARK: - Actions

    func buy(_ plan: Plan) async {
        await purchase(productID: plan.productID)
    }

    /// False when it did not finish; `lastError` then says why, unless the user closed Apple's sign-in.
    @discardableResult
    func restore() async -> Bool {
        do {
            try await AppStore.sync()
            await reconcileOwnership()
            await refreshEntitlements()
            await applyLatestPurchases()
            return true
        } catch StoreKitError.userCancelled {
            return false
        } catch {
            // Apple's servers could not be asked, but the phone may already know the purchase.
            let before = (hasAccess, hasToolkit, ownsLifetime)
            await applyLatestPurchases()
            if before != (hasAccess, hasToolkit, ownsLifetime) { return true }
            lastError = error.localizedDescription
            return false
        }
    }

    #if DEBUG
    /// Previews and screenshot tests only: show the paywall as if the user were on
    /// `plan`. The next refreshEntitlements() overwrites it with the real answer.
    func debugSetActivePlan(_ plan: Plan?) { activePlan = plan }

    /// Tests only: the state after Apple's entitlement list came back empty on a new phone.
    func debugForgetAccess() {
        publish(expiry: nil)
        publish(toolkitExpiry: nil)
    }
    #endif

    // MARK: - Internals

    // SharedSettings is an App Group UserDefaults suite, not scoped to any
    // Apple ID: a restored backup, a fresh install inheriting leftover App
    // Group state, or a switch to a different Apple ID can leave a stale
    // expiry on disk that refreshEntitlements() would otherwise carry forward (by design, to survive the StoreKit cache-lag
    // case). AppTransaction.appTransactionID is Apple's account-scoped
    // answer to "has this Apple ID obtained this app before": a mismatch
    // against the persisted owner means the state on disk belongs to someone
    // else and must be cleared before refreshEntitlements runs.
    private func reconcileOwnership() async {
        guard let result = try? await AppTransaction.shared,
              case .verified(let appTransaction) = result else {
            logger.notice("reconcileOwnership: AppTransaction unavailable/unverified; leaving persisted state as-is")
            return
        }
        let currentOwner = appTransaction.appTransactionID
        guard let persistedOwner = SharedSettings.ownerAppTransactionID, persistedOwner != currentOwner else {
            SharedSettings.ownerAppTransactionID = currentOwner
            return
        }
        logger.notice("reconcileOwnership: App Group state belongs to a different Apple ID; clearing persisted access state")
        SharedSettings.tlsSubscriptionExpiry = nil
        ToolkitPersistence.expiry = nil
        SharedSettings.ownerAppTransactionID = currentOwner
    }

    private func purchase(productID: String) async {
        if products[productID] == nil { await loadProducts() }
        guard let product = products[productID] else {
            logger.error("purchase(\(productID)): product not loaded, aborting")
            lastError = "Product unavailable. Check your connection and try again."
            return
        }
        let started = Date()
        do {
            let result = try await product.purchase()
            let elapsed = Date().timeIntervalSince(started)
            switch result {
            case .success(let verification):
                logger.info("purchase(\(productID)): success after \(elapsed, format: .fixed(precision: 2))s")
                await handle(verification)
            case .userCancelled:
                // Intentionally no user-facing error. A genuine cancel takes
                // human time; a sub-second .userCancelled with no sheet is the
                // StoreKit Testing regression described at the top of the file.
                logger.notice("purchase(\(productID)): userCancelled after \(elapsed, format: .fixed(precision: 2))s\(elapsed < 1 ? " (too fast for a real cancel; StoreKit Testing likely never presented a sheet)" : "")")
            case .pending:
                logger.notice("purchase(\(productID)): pending")
                pendingMessage = "Purchase sent for approval. Access unlocks once it is approved."
            @unknown default:
                logger.error("purchase(\(productID)): unknown PurchaseResult \(String(describing: result))")
            }
        } catch {
            logger.error("purchase(\(productID)): threw \(error.localizedDescription) (\(String(describing: error)))")
            lastError = error.localizedDescription
        }
    }

    private func handle(_ result: VerificationResult<Transaction>) async {
        guard case .verified(let transaction) = result else {
            if case .unverified(let tx, let verificationError) = result {
                logger.error("handle: unverified transaction product=\(tx.productID) reason=\(String(describing: verificationError))")
            }
            lastError = "Purchase could not be verified. Please try again."
            return
        }
        logger.info("handle: verified product=\(transaction.productID) id=\(transaction.id) purchaseDate=\(transaction.purchaseDate) revoked=\(transaction.revocationDate != nil)")
        // A revocation (refund) is the one positive signal that persisted access
        // must go: refreshEntitlements() deliberately keeps persisted state when
        // an entitlement is merely absent from currentEntitlements (cache lag).
        // refreshEntitlements() then recomputes, so a remaining valid entitlement
        // (e.g. a subscription after a refunded lifetime) restores access.
        if transaction.revocationDate != nil, TLSInspectionProduct.all.contains(transaction.productID) {
            logger.notice("handle: \(transaction.productID) revoked; clearing persisted expiry")
            SharedSettings.tlsSubscriptionExpiry = nil
        }
        if transaction.revocationDate != nil, ToolkitProduct.all.contains(transaction.productID) {
            logger.notice("handle: Toolkit revoked; clearing the stored expiry")
            ToolkitPersistence.expiry = nil
        }
        await transaction.finish()
        await refreshEntitlements()
        applyIfMissing(transaction)
        if transaction.revocationDate == nil, let plan = Plan(productID: transaction.productID), plan != .lifetime {
            scheduleStatusCatchUp(for: plan)
        }
    }

    // A group's subscription status can lag a new or changed plan by a few
    // seconds (and can list the old plan's status too), so the status line and
    // the paywall's current plan would stay stale until the next foreground.
    // Re-read the real StoreKit answer a few times; stop as soon as it matches.
    private var catchUpTask: Task<Void, Never>?

    private func scheduleStatusCatchUp(for plan: Plan) {
        catchUpTask?.cancel()
        catchUpTask = Task { [weak self] in
            for seconds in [1.0, 2.0, 4.0] {
                try? await Task.sleep(for: .seconds(seconds))
                if Task.isCancelled { return }
                await self?.refreshEntitlements()
                if self?.activePlan == plan { return }
            }
        }
    }

    /// The status that describes the plan the user is on now: live states beat
    /// expired ones, then the latest expiry wins (after a plan change the group
    /// can report both the old and the new plan).
    static func preferredStatus(_ statuses: [Product.SubscriptionInfo.Status]) -> Product.SubscriptionInfo.Status? {
        func rank(_ status: Product.SubscriptionInfo.Status) -> (live: Int, expiry: Date) {
            guard case .verified(let tx) = status.transaction else { return (-1, .distantPast) }
            let live = (status.state == .subscribed || status.state == .inGracePeriod
                        || status.state == .inBillingRetryPeriod) ? 1 : 0
            return (live, tx.expirationDate ?? .distantPast)
        }
        return statuses.max { a, b in
            let (ra, rb) = (rank(a), rank(b))
            return ra.live != rb.live ? ra.live < rb.live : ra.expiry < rb.expiry
        }
    }

    // Transaction.currentEntitlements is a local cache that can lag the transaction
    // StoreKit just handed us (Apple forums 820813 / 823454). If refreshEntitlements()
    // didn't see this transaction, apply it directly: it is already verified.
    private func applyIfMissing(_ transaction: Transaction) {
        guard transaction.revocationDate == nil, !transaction.isUpgraded else { return }
        // Pro replaces Toolkit in the group, and an empty list would keep the stored Toolkit date.
        if TLSInspectionProduct.subscriptions.contains(transaction.productID),
           let e = transaction.expirationDate, e > Date(), toolkitExpiry != nil {
            logger.notice("handle: Pro replaces Toolkit; clearing its expiry")
            publish(toolkitExpiry: nil)
        }
        if ToolkitProduct.all.contains(transaction.productID) {
            if let e = transaction.expirationDate, e > (toolkitExpiry ?? .distantPast) { publish(toolkitExpiry: e) }
        } else if transaction.productID == TLSInspectionProduct.lifetime, expiry != .distantFuture {
            logger.notice("handle: currentEntitlements lagged; applying lifetime access directly")
            publish(expiry: .distantFuture)
        } else if TLSInspectionProduct.subscriptions.contains(transaction.productID),
           let e = transaction.expirationDate, e > (expiry ?? .distantPast) {
            logger.notice("handle: currentEntitlements lagged; applying subscription expiry directly")
            publish(expiry: e)
        }
    }

    /// Apple's entitlement list can be empty although a purchase is valid, so Restore also asks for the latest purchase of each product.
    func applyLatestPurchases() async {
        // Lifetime comes first and is also looked for beside a subscription, which would end.
        for plan in [Plan.lifetime, .yearly, .monthly] + Plan.toolkit where plan == .lifetime ? !ownsLifetime : !hasAccess {
            guard case .verified(let transaction)? = await Transaction.latest(for: plan.productID),
                  transaction.expirationDate.map({ $0 > Date() }) ?? true else { continue }
            applyIfMissing(transaction)
        }
    }

    func refreshEntitlements() async {
        var entries: [TLSEntitlement.Entry] = []

        for await result in Transaction.currentEntitlements {
            guard case .verified(let transaction) = result else { continue }
            entries.append(TLSEntitlement.Entry(productID: transaction.productID,
                                                expirationDate: transaction.expirationDate,
                                                isRevoked: transaction.revocationDate != nil))
        }
        let seen = entries.filter { !$0.isRevoked }.map(\.productID)
        // Lifetime maps to .distantFuture and so wins over any subscription.
        var best = TLSEntitlement.expiry(from: entries)
        var toolkit = ToolkitEntitlement.expiry(from: entries, stored: ToolkitPersistence.expiry, now: Date())

        // Subscription UI state comes from the subscription group only; a
        // lifetime-only owner stays at .none.
        var ui: SubscriptionUIState = .none
        var subscribedProductID: String?, nextPlan: Plan?
        var ownPrice: SubscriberPrice?, nextPrice: SubscriberPrice?
        if let sub = groupSubscription {
            trialEligible = await sub.isEligibleForIntroOffer
            if let status = Self.preferredStatus((try? await sub.status) ?? []),
               case .verified(let info) = status.renewalInfo,
               case .verified(let tx) = status.transaction {
                let exp = tx.expirationDate ?? .now
                subscribedProductID = tx.productID
                nextPlan = info.willAutoRenew ? info.autoRenewPreference.flatMap(Plan.init(productID:)) : nil
                nextPrice = info.willAutoRenew ? SubscriberPrice(amount: info.renewalPrice, currencyCode: info.currency?.identifier) : nil
                // A free trial or offer costs something else than the plan, so its price says nothing here.
                let paid = tx.offerType == nil ? SubscriberPrice(amount: tx.price, currencyCode: tx.currency?.identifier) : nil
                ownPrice = PaywallPricing.ownPrice(renewal: nextPrice, renewsSamePlan: info.autoRenewPreference == tx.productID, paid: paid)
                switch status.state {
                case .subscribed:
                    ui = info.willAutoRenew ? .active(renews: exp) : .cancelled(expires: exp)
                case .inGracePeriod:
                    // Access continues through the grace period.
                    if let g = info.gracePeriodExpirationDate {
                        if ToolkitProduct.all.contains(tx.productID) {
                            toolkit = max(toolkit ?? .distantPast, g)
                        } else {
                            best = max(best ?? .distantPast, g)
                        }
                    }
                    ui = .billingRetry
                case .inBillingRetryPeriod:
                    ui = .billingRetry
                default:
                    ui = .expired
                }
            }
        }
        subscriptionState = ui
        let statusPlan = subscribedProductID.flatMap(Plan.init(productID:))
        if subscriptionPlan != statusPlan { subscriptionPlan = statusPlan }
        if currentPlanPrice != ownPrice { currentPlanPrice = ownPrice }
        if renewalPlan != nextPlan { renewalPlan = nextPlan }
        if renewalPrice != nextPrice { renewalPrice = nextPrice }

        // An empty currentEntitlements (cold launch, offline) must not clear paid
        // access. Persisted state can only outlive the store by its own expiry
        // date; explicit revocations are cleared in handle(). A persisted lifetime
        // has no expiry of its own, so a refund that never reached handle() is
        // caught here from the latest lifetime transaction.
        if best == nil, let persisted = SharedSettings.tlsSubscriptionExpiry {
            var lifetimeRevoked: Bool?
            if persisted == .distantFuture,
               case .verified(let latest)? = await Transaction.latest(for: TLSInspectionProduct.lifetime) {
                lifetimeRevoked = latest.revocationDate != nil
            }
            best = TLSEntitlement.persistedFallback(persisted, now: Date(), latestLifetimeRevoked: lifetimeRevoked)
            if let best {
                logger.notice("refreshEntitlements: absent from currentEntitlements; keeping persisted expiry \(best)")
            } else if lifetimeRevoked == true {
                logger.notice("refreshEntitlements: latest lifetime transaction is revoked; dropping persisted lifetime access")
            }
        }
        logger.info("refreshEntitlements: currentEntitlements=\(seen) expiry=\(best.map { "\($0)" } ?? "nil")")
        publish(expiry: best)
        publish(toolkitExpiry: toolkit)
        let plan = PaywallPricing.currentPlan(ownsLifetime: ownsLifetime,
                                              subscriptionState: ui,
                                              subscriptionProductID: subscribedProductID)
        if activePlan != plan { activePlan = plan }
    }

    private func publish(toolkitExpiry newExpiry: Date?) {
        if toolkitExpiry != newExpiry { toolkitExpiry = newExpiry }
        ToolkitPersistence.expiry = newExpiry
    }

    private func publish(expiry newExpiry: Date?) {
        // Only assign (and thus only publish) on an actual change: @Published fires
        // objectWillChange on every assignment regardless of equality, and an
        // unconditional reassignment re-renders SettingsView at an arbitrary moment,
        // which can cancel an in-flight sheet presentation.
        if expiry != newExpiry { expiry = newExpiry }
        let lifetime = newExpiry == .distantFuture
        if ownsLifetime != lifetime { ownsLifetime = lifetime }
        // A lifetime purchase applied directly (applyIfMissing) must mark the paywall
        // too; refreshEntitlements recomputes the subscription case right after.
        if lifetime, activePlan != .lifetime { activePlan = .lifetime }

        // Mirrored into the shared App Group suite so the PacketTunnel extension
        // (a separate process with no StoreKit entitlement checks of its own) can
        // gate on it, and so the next launch is seeded before StoreKit responds.
        SharedSettings.tlsSubscriptionExpiry = newExpiry
    }
}
