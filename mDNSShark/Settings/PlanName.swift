// mDNSShark/Settings/PlanName.swift

/// What the two offers are called, the same as their names in the App Store. Pro holds TLS Inspection and all of Toolkit.
enum PlanName {
    static let toolkit = "Toolkit"
    static let pro = "Pro"

    /// The label of an action that needs a purchase: "PDF, Toolkit".
    static func locked(_ action: String, by plan: String) -> String { "\(action), \(plan)" }
}
