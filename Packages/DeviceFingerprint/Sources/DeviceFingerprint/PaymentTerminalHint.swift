import Foundation

/// Makers whose network products are payment terminals, as the bundled OUI table spells them.
public enum PaymentTerminalHint {
    /// Matched whole and case-sensitively: a substring would hit `Blue Clover Devices` or `CLOVER ELECTRONICS CO.,LTD.`.
    public static let vendorNames: Set<String> = [
        "Clover Network, Inc.", "Verifone, Inc.", "INGENICO", "INGENICO TERMINALS SAS", "PAX Computer Technology(Shenzhen) Ltd.",
    ]

    public static func isPaymentTerminalVendor(_ manufacturer: String) -> Bool { vendorNames.contains(manufacturer) }
}
