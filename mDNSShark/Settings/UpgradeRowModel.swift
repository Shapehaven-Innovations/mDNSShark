// mDNSShark/Settings/UpgradeRowModel.swift
import Foundation

/// The two offers at the top of Settings. What each one holds is on the page it opens.
struct UpgradeRowModel: Equatable, Identifiable {
    let context: PaywallContext
    let title: String
    /// A store price or what the user already has; nil until the store answers.
    let trailing: String?
    var id: PaywallContext { context }

    /// Toolkit has no row while the store does not offer it. `tlsStatus` is nil for a user without a plan.
    static func rows(toolkit: ToolkitOffer, tlsStatus: String?, tlsFrom: String?) -> [UpgradeRowModel] {
        let toolkitTrailing: String?
        switch toolkit {
        case .forSale(let from): toolkitTrailing = "from \(from)"
        case .included: toolkitTrailing = "Included"
        case .subscribed: toolkitTrailing = "Subscribed"
        case .paymentIssue: toolkitTrailing = "Payment issue"
        case .unavailable: toolkitTrailing = nil
        }
        let tls = UpgradeRowModel(context: .tls, title: PlanName.pro, trailing: tlsStatus ?? tlsFrom.map { "from \($0)" })
        guard let toolkitTrailing else { return [tls] }
        return [UpgradeRowModel(context: .toolkit, title: PlanName.toolkit, trailing: toolkitTrailing), tls]
    }

    static func tlsStatus(hasAccess: Bool, ownsLifetime: Bool, state: SubscriptionUIState, plan: PurchaseManager.Plan?) -> String? {
        if ownsLifetime { return "Lifetime" }
        if state == .billingRetry, plan?.isToolkit != true { return "Payment issue" }
        return hasAccess ? "Subscribed" : nil
    }
}
