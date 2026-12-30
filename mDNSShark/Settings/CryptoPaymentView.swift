import SwiftUI

/// How to pay with crypto through an Apple gift card. Text only: the purchase itself is always Apple's own.
struct CryptoPaymentView: View {
    private static let steps = [
        "Buy a US Apple gift card with crypto from a third-party seller. Bitrefill is one option.",
        "Redeem it in the App Store. The amount is added to your Apple Account balance.",
        "Buy \(PlanName.toolkit) or \(PlanName.pro) here as usual. Apple uses your balance first."
    ]

    var body: some View {
        List {
            Section {
                Text("mDNSShark does not take crypto itself. If you prefer not to give Apple a bank card, you can use a gift card instead.")
            }
            Section("Steps") {
                ForEach(Array(Self.steps.enumerated()), id: \.offset) { index, step in
                    Label {
                        Text(step)
                    } icon: {
                        Image(systemName: "\(index + 1).circle").foregroundStyle(AppColors.info)
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("Step \(index + 1). \(step)")
                }
            }
            Section("Good to know") {
                Text("US gift cards work only with a US Apple Account. For another country, buy a card for that country.")
                Text("This is not anonymous. Apple links the purchase to your Apple Account, and the card seller has its own privacy policy.")
                Text("Sellers are independent of mDNSShark. Check their terms first, because gift cards usually cannot be refunded.")
            }
        }
        .font(.body)
        .listStyle(.insetGrouped)
        .navigationTitle("Pay with crypto")
        .navigationBarTitleDisplayMode(.inline)
    }
}
