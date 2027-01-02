// mDNSShark/Settings/PaywallPricing.swift
// Pure plan and pricing rules for PaywallView. Prices themselves always come from StoreKit.
import Foundation

/// What the Toolkit offer can say to this user.
enum ToolkitOffer: Equatable {
    /// The lowest billed amount with its period.
    case forSale(from: String)
    /// A running Pro plan already unlocks it.
    case included
    case subscribed
    case paymentIssue
    /// The store has not returned a product.
    case unavailable
}

/// Which offer the paywall opens with.
enum PaywallContext: Hashable, Identifiable {
    case tls, toolkit

    var id: Self { self }
}

/// An amount from the user's own transaction or renewal, not from the product for sale.
struct SubscriberPrice: Equatable {
    let amount: Decimal
    let currencyCode: String

    init(amount: Decimal, currencyCode: String) {
        self.amount = amount
        self.currencyCode = currencyCode
    }

    init?(amount: Decimal?, currencyCode: String?) {
        guard let amount, let currencyCode else { return nil }
        self.init(amount: amount, currencyCode: currencyCode)
    }

    var text: String { amount.formatted(.currency(code: currencyCode)) }
}

enum PaywallPricing {
    typealias Plan = PurchaseManager.Plan

    /// Preselected plan, shown with the best-value badge.
    static let defaultPlan: Plan = .yearly

    static let manageSubscriptionsPath = "Settings > Apple Account > Subscriptions"

    /// Yearly price spread over 12 months, rounded half-up to 2 decimals (14.99 -> 1.25).
    static func monthlyEquivalent(ofYearly price: Decimal) -> Decimal {
        var perMonth = price / 12
        var rounded = Decimal()
        NSDecimalRound(&rounded, &perMonth, 2, .plain)
        return rounded
    }

    static func name(of plan: Plan) -> String {
        switch plan {
        case .yearly, .toolkitYearly: return "Yearly"
        case .monthly, .toolkitMonthly: return "Monthly"
        case .lifetime: return "Lifetime"
        }
    }

    /// "Pro Yearly", the same as the plan's name in the App Store.
    static func fullName(of plan: Plan) -> String { "\(plan.isToolkit ? PlanName.toolkit : PlanName.pro) \(name(of: plan))" }

    // MARK: - Current plan

    /// The plan to mark "Current plan". Lifetime wins over any subscription. A
    /// subscription counts while it is active or cancelled but still paid up; billing
    /// retry, expired and never-subscribed users get no marker, so every plan stays
    /// purchasable for them. An unknown subscription product id marks nothing.
    static func currentPlan(ownsLifetime: Bool,
                            subscriptionState: SubscriptionUIState,
                            subscriptionProductID: String?) -> Plan? {
        if ownsLifetime { return .lifetime }
        switch subscriptionState {
        case .active, .cancelled:
            guard let id = subscriptionProductID, let plan = Plan(productID: id),
                  plan != .lifetime else { return nil }
            return plan
        case .billingRetry, .expired, .none:
            return nil
        }
    }

    /// The plan preselected on open: the default, unless that is the current plan, in
    /// which case the lifetime upgrade. Never the current plan itself. Toolkit has no lifetime, so monthly stands in.
    static func defaultSelection(currentPlan: Plan?, context: PaywallContext = .tls) -> Plan {
        if context == .toolkit { return currentPlan == .toolkitYearly ? .toolkitMonthly : .toolkitYearly }
        return currentPlan == defaultPlan ? .lifetime : defaultPlan
    }

    /// The plan to act on: the user's pick when it is offered and not already theirs,
    /// else the default selection, else the first offered plan that is not theirs.
    /// Falls back to the default selection when nothing is offered yet (no product
    /// loaded), so the disabled button still names a plan.
    static func effectiveSelection(selected: Plan?, currentPlan: Plan?, available: [Plan], context: PaywallContext = .tls) -> Plan {
        let purchasable = available.filter { $0 != currentPlan }
        if let selected, purchasable.contains(selected) { return selected }
        let preferred = defaultSelection(currentPlan: currentPlan, context: context)
        if purchasable.contains(preferred) || purchasable.isEmpty { return preferred }
        return purchasable[0]
    }

    /// Lifetime owners have nothing left to buy; the button stays visible but inert.
    static func purchasingDisabled(currentPlan: Plan?) -> Bool {
        currentPlan == .lifetime
    }

    /// What the current-plan row says under its name: the renewal or end date from
    /// the subscription status, nothing when that is unknown (or for lifetime).
    static func currentPlanSubtitle(state: SubscriptionUIState) -> String? {
        switch state {
        case .active(let renews):    return "Renews \(renews.formatted(date: .abbreviated, time: .omitted))"
        case .cancelled(let expires): return "Ends \(expires.formatted(date: .abbreviated, time: .omitted))"
        case .billingRetry, .expired, .none: return nil
        }
    }

    // MARK: - Trial and billing wording

    /// Trial wording is shown only to users StoreKit reports as eligible (the caller
    /// passes nil otherwise) who are on no plan at all: a subscriber or lifetime owner
    /// never sees a trial offer, whatever eligibility says.
    static func trialText(_ storeTrialText: String?, currentPlan: Plan?) -> String? {
        currentPlan == nil ? storeTrialText : nil
    }

    /// The billed amount with its period, e.g. "$14.99/year"; nil without a price.
    static func billedText(price: String?, period: String?) -> String? {
        guard let price else { return nil }
        return period.map { "\(price)/\($0)" } ?? price
    }

    /// Plan row subtitle. The amount always appears, trial wording only when allowed.
    static func rowSubtitle(for plan: Plan, trialText: String?, billed: String?, lifetimePrice: String?) -> String? {
        switch plan {
        case .yearly, .monthly, .toolkitYearly, .toolkitMonthly:
            guard let billed else { return nil }
            if let trialText { return "\(trialText.capitalizedFirst), then \(billed)" }
            return "Billed \(billed)"
        case .lifetime:
            // The amount stands beside it in the row.
            return lifetimePrice == nil ? nil : "One-time purchase"
        }
    }

    // MARK: - Toolkit

    static func toolkitOffer(hasTLS: Bool, subscribed: Bool, paymentIssue: Bool, from: String?) -> ToolkitOffer {
        if hasTLS { return .included }
        if paymentIssue { return .paymentIssue }
        if subscribed { return .subscribed }
        return from.map(ToolkitOffer.forSale) ?? .unavailable
    }

    /// The offer to show: the Pro plans stand in when Toolkit cannot be sold, so a locked action never leads to an empty sheet.
    static func shownContext(_ context: PaywallContext, offer: ToolkitOffer, loadFinished: Bool) -> PaywallContext {
        context == .toolkit && offer == .unavailable && loadFinished ? .tls : context
    }

    /// What Restore found, for the alert after it.
    static func restoreMessage(hasTLS: Bool, hasToolkit: Bool) -> String {
        if hasTLS { return "\(PlanName.pro) is active. It includes TLS Inspection and \(PlanName.toolkit)." }
        return hasToolkit ? "\(PlanName.toolkit) is active." : "Apple returned no active purchase for this Apple Account. If you bought \(PlanName.toolkit) or \(PlanName.pro), "
            + "check that you are signed in with the account you bought it with, restart your iPhone and restore again."
    }

    // MARK: - The subscriber's own price

    /// The price of the plan the user is on. The renewal price is for the plan they renew into, so after a switch it is not this one.
    static func ownPrice(renewal: SubscriberPrice?, renewsSamePlan: Bool, paid: SubscriberPrice?) -> SubscriberPrice? {
        (renewsSamePlan ? renewal : nil) ?? paid
    }

    /// The store's price is the one for new buyers, so it is only used when the user's own is unknown.
    static func currentPlanPrice(own: SubscriberPrice?, displayPrice: String?) -> String? { own?.text ?? displayPrice }

    /// Settings' line for a running subscription. After a scheduled change the price is the next plan's, so both plans are named.
    static func renewalStatus(plan: Plan?, next: Plan?, renews: Date, price: SubscriberPrice?) -> String {
        let name = plan.map(fullName) ?? "Subscription", date = renews.formatted(date: .abbreviated, time: .omitted)
        let cost = price.map { " at \($0.text)" } ?? ""
        if let next, let plan, next != plan { return "\(name) ends \(date). \(fullName(of: next)) starts then\(cost)." }
        return "\(name) renews \(date)\(cost)."
    }

    /// The line directly above the primary button (guideline 3.1.2: the billed amount
    /// is at least as prominent as any trial wording). Nil for a lifetime owner.
    static func offerLine(for plan: Plan, currentPlan: Plan?, trialText: String?,
                          billed: String?, lifetimePrice: String?) -> String? {
        if purchasingDisabled(currentPlan: currentPlan) { return nil }
        switch plan {
        case .lifetime:
            return lifetimePrice.map { "\($0) one-time purchase" }
        case .yearly, .monthly, .toolkitYearly, .toolkitMonthly:
            guard let billed else { return nil }
            if let trialText = Self.trialText(trialText, currentPlan: currentPlan) {
                return "\(trialText.capitalizedFirst), then \(billed)"
            }
            return "Billed \(billed), auto-renews"
        }
    }

    /// Primary button label. Lifetime never mentions a trial; neither does a switch
    /// between subscriptions.
    static func buttonTitle(for plan: Plan, currentPlan: Plan?, trialText: String?, lifetimePrice: String?) -> String {
        if purchasingDisabled(currentPlan: currentPlan) { return "You have Lifetime access" }
        switch plan {
        case .lifetime:
            if let lifetimePrice { return "Buy once for \(lifetimePrice)" }
            return "Buy once"
        case .yearly, .monthly, .toolkitYearly, .toolkitMonthly:
            if let currentPlan { return "Switch to \(currentPlan.isToolkit == plan.isToolkit ? name(of: plan) : fullName(of: plan))" }
            if let trialText = Self.trialText(trialText, currentPlan: currentPlan) { return "Start \(trialText)" }
            return "Subscribe"
        }
    }

    static func buttonTitle(for plan: Plan, trialText: String?, lifetimePrice: String?) -> String {
        buttonTitle(for: plan, currentPlan: nil, trialText: trialText, lifetimePrice: lifetimePrice)
    }

    /// Guideline 3.1.2 disclosure for the selected plan: billed amount, auto-renewal,
    /// charge timing and how to cancel. Subscribers switching plans are told the change
    /// follows Apple's rules; subscribers buying lifetime that their subscription keeps
    /// renewing until cancelled.
    static func disclosure(for plan: Plan, currentPlan: Plan?, trialText: String?,
                           billed: String?, lifetimePrice: String?) -> String {
        if purchasingDisabled(currentPlan: currentPlan) {
            return "Lifetime access is already on this Apple Account."
        }
        let trialText = Self.trialText(trialText, currentPlan: currentPlan)
        switch plan {
        case .lifetime:
            var text = lifetimePrice.map { "Lifetime: \($0) once. " } ?? ""
            text += "One-time purchase. No subscription. Charged to your Apple Account at purchase."
            if currentPlan != nil {
                text += " Your current subscription keeps renewing until you cancel it in \(manageSubscriptionsPath)."
            }
            return text
        case .yearly, .monthly, .toolkitYearly, .toolkitMonthly:
            var text = ""
            if let billed {
                text += "\(name(of: plan)): \(billed)\(trialText != nil ? " after the trial" : ""). "
            }
            text += "Auto-renews until cancelled. "
            if currentPlan != nil {
                text += "Switching follows Apple's subscription change rules: an upgrade starts now, a downgrade at the end of the current period. "
            } else {
                text += "Charged to your Apple Account \(trialText != nil ? "when the trial ends" : "at purchase"). "
            }
            text += "Cancel at least 24 hours before renewal in \(manageSubscriptionsPath)."
            return text
        }
    }
}

extension String {
    var capitalizedFirst: String { prefix(1).uppercased() + dropFirst() }
}
