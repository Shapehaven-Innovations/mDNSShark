import Foundation

/// What a Samsung TV publishes about itself at `GET /api/v2/` on port 8001, readable by anyone on its network.
public struct SamsungTVInfo: Equatable, Sendable {
    public let name: String?
    public let model: String?
    public let os: String?
    /// The address of its Wi-Fi, also when the TV answers over its cable. Nil when it is no address.
    public let wifiMAC: String?
    public let leaves: Leaves

    /// Nil unless the reply says it comes from a Samsung TV.
    public static func parse(_ json: Data) -> SamsungTVInfo? {
        guard let leaves = JSONLeaves.read(json), let root = try? JSONSerialization.jsonObject(with: json) as? [String: Any],
              let device = root["device"] as? [String: Any], (device["type"] as? String)?.hasPrefix("Samsung SmartTV") == true else { return nil }
        func text(_ key: String) -> String? {
            guard var value = device[key] as? String else { return nil }
            for (entity, plain) in [("&quot;", "\""), ("&apos;", "'"), ("&#39;", "'"), ("&lt;", "<"), ("&gt;", ">"), ("&amp;", "&")] { value = value.replacingOccurrences(of: entity, with: plain) }
            let clean = value.removingControls.trimmingCharacters(in: .whitespaces).prefix(64)
            return clean.isEmpty ? nil : String(clean)
        }
        return SamsungTVInfo(name: text("name"), model: text("modelName"), os: text("OS"), wifiMAC: text("wifiMac").flatMap(address), leaves: leaves)
    }

    private static func address(_ text: String) -> String? {
        let digits = text.filter(\.isHexDigit)
        return digits.count == 12 && digits.contains { $0 != "0" } && text.allSatisfy { $0.isHexDigit || $0 == ":" || $0 == "-" } ? text : nil
    }
}
