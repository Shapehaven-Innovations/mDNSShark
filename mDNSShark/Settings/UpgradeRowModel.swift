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

    /// Pro Tools has no row while the store does not offer it. `tlsStatus` is nil for a user without a plan.
    static func rows(proTools: ProToolsCardState, tlsStatus: String?, tlsFrom: String?) -> [UpgradeRowModel] {
        let proToolsTrailing: String?
        switch proTools {
        case .buy(let price): proToolsTrailing = price
        case .included: proToolsTrailing = "Included"
        case .purchased: proToolsTrailing = "Purchased"
        case .unavailable: proToolsTrailing = nil
        }
        let tls = UpgradeRowModel(context: .tls, symbol: "lock.open.fill", title: "TLS Inspection", subtitle: "Includes Pro Tools",
                                  trailing: tlsStatus ?? tlsFrom.map { "from \($0)" })
        guard let proToolsTrailing else { return [tls] }
        return [UpgradeRowModel(context: .proTools, symbol: "clock.arrow.circlepath", title: "Pro Tools",
                                subtitle: "PDF report, history, exports", trailing: proToolsTrailing), tls]
    }

    static func tlsStatus(hasAccess: Bool, ownsLifetime: Bool, state: SubscriptionUIState) -> String? {
        if ownsLifetime { return "Lifetime" }
        if state == .billingRetry { return "Payment issue" }
        return hasAccess ? "Subscribed" : nil
    }
}
