// mDNSShark/Settings/UpgradeRowModel.swift
import Foundation

/// The two offers at the top of Settings.
struct UpgradeRowModel: Equatable, Identifiable {
    let context: PaywallContext
    let symbol: String
    let title: String
    let subtitle: String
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
        let tls = UpgradeRowModel(context: .tls, symbol: "lock.open.fill", title: PlanName.pro,
                                  subtitle: "TLS Inspection, plus everything in \(PlanName.toolkit)",
                                  trailing: tlsStatus ?? tlsFrom.map { "from \($0)" })
        guard let toolkitTrailing else { return [tls] }
        return [UpgradeRowModel(context: .toolkit, symbol: "clock.arrow.circlepath", title: PlanName.toolkit,
                                subtitle: "PDF report, exports, change history, cURL, saved requests", trailing: toolkitTrailing), tls]
    }

    static func tlsStatus(hasAccess: Bool, ownsLifetime: Bool, state: SubscriptionUIState, plan: PurchaseManager.Plan?) -> String? {
        if ownsLifetime { return "Lifetime" }
        if state == .billingRetry, plan?.isToolkit != true { return "Payment issue" }
        return hasAccess ? "Subscribed" : nil
    }
}
