import Foundation

/// What a host name says about its device. Names are set by the maker or the owner, so every value is likely and never certain.
public struct HostNameHint: Equatable, Sendable {
    public enum Device: Sendable { case phone, tablet, computer, watch, tv, speaker }
    public let device: Device
    public let os: String
    /// False for Android tablets and watches, which must not be shown as an iPad or an Apple Watch.
    public var isApple: Bool { !os.hasPrefix("Android") && !os.hasPrefix("Wear OS") && !os.hasPrefix("Windows") }

    /// Reads the first label of the name: "Ian-iPhone.local." and "iPhone-1120.lan" both name an iPhone.
    public init?(_ name: String) {
        let label = name.lowercased().split(separator: ".").first.map(String.init) ?? ""
        let words = label.split { !$0.isLetter && !$0.isNumber }.map(String.init)
        guard let first = words.first else { return nil }
        // Only the maker's own default, such as "Mac-1029"; a longer name with "mac" in it says nothing.
        func isDefault(_ word: String) -> Bool { first == word && words.dropFirst().allSatisfy { Int($0) != nil } }

        if label.contains("iphone") {
            (device, os) = (.phone, "iOS (likely)")
        } else if label.contains("ipad") {
            (device, os) = (.tablet, "iPadOS (likely)")
        } else if label.contains("macbook") || words.contains("imac") || label.contains("mac-mini") || label.contains("mac-studio") || isDefault("mac") {
            (device, os) = (.computer, "macOS (likely)")
        } else if label.contains("apple-watch") || label.contains("applewatch") || isDefault("watch") {
            (device, os) = (.watch, "watchOS (likely)")
        } else if label.contains("apple-tv") || label.contains("appletv") {
            (device, os) = (.tv, "tvOS (likely)")
        } else if label.contains("homepod") {
            (device, os) = (.speaker, "HomePod software (likely)")
        } else if first.hasPrefix("android") || first == "pixel" || first == "galaxy" {
            let other = words.contains(where: { $0.hasPrefix("watch") }) ? Device.watch : words.contains("tab") || words.contains("tablet") ? .tablet : .phone
            (device, os) = (other, other == .watch ? "Wear OS (likely)" : "Android (likely)")
        } else if Self.isGalaxyDefault(words) {
            (device, os) = (.phone, "Android (likely)")
        } else if words.count == 2, first == "desktop" || first == "laptop", words[1].count == 7 {
            // Windows setup names a PC "DESKTOP-" or "LAPTOP-" and seven characters.
            (device, os) = (.computer, "Windows (likely)")
        } else {
            return nil
        }
    }

    /// Samsung names a phone after its owner and model, "Sam's S23", which arrives as "Sam-s-S23".
    private static func isGalaxyDefault(_ words: [String]) -> Bool {
        guard let owner = words.firstIndex(of: "s"), owner > 0, words.count > owner + 1 else { return false }
        let model = words[owner + 1]
        if model == "z", words.count > owner + 2 { return words[owner + 2].hasPrefix("fold") || words[owner + 2].hasPrefix("flip") }
        return model.count == 3 && model.hasPrefix("s2") && model.last?.isNumber == true
    }
}
