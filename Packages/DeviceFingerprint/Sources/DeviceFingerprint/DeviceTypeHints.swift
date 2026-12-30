import Foundation

/// Words that only a television or its maker's screen range puts in a product name, such as "55\" Crystal UHD" or "[LG] webOS TV".
public enum TVHint {
    private static let words: Set<String> = ["tv", "uhd", "qled", "oled", "qned", "nanocell", "bravia", "webostv", "smarttv"]

    public static func isTV(_ name: String) -> Bool {
        name.lowercased().split { !$0.isLetter && !$0.isNumber }.contains { words.contains(String($0)) }
    }
}

/// Makers that settle a type when the device itself says nothing. A vendor fact from the MAC, so only a last resort.
public enum MakerTypeHint {
    private static let iot = ["espressif", "tuya", "allterco", "shelly", "itead", "nest labs", "amazon technologies", "lifx", "signify", "philips lighting", "wyze"]

    public static func isIoTMaker(_ manufacturer: String) -> Bool {
        let lower = manufacturer.lowercased()
        return iot.contains { lower.hasPrefix($0) }
    }

    /// Espressif sells the network chip, so its MAC says nothing about who made the device.
    public static func isChipMaker(_ manufacturer: String) -> Bool { manufacturer.lowercased().hasPrefix("espressif") }

    /// Makers whose smart home products are lights.
    public static func isLightMaker(_ manufacturer: String) -> Bool {
        let lower = manufacturer.lowercased()
        return ["lifx", "signify", "philips lighting"].contains { lower.hasPrefix($0) }
    }

    /// Intel sells its network adapters for PCs.
    public static func isPCAdapterMaker(_ manufacturer: String) -> Bool { manufacturer.lowercased().hasPrefix("intel corporate") }
}
