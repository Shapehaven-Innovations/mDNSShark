import Foundation

/// HomeKit accessory advertisement carried in Apple Continuity type 0x06.
public struct HomeKitBLEAdvertisement: Equatable, Sendable {
    public var category: Int
    public var pairingEnabled: Bool
    public var categoryKind: DeviceKind?
    /// The accessory's own identifier, the same for as long as it stays paired.
    public var deviceID: String?

    public init(category: Int, pairingEnabled: Bool, categoryKind: DeviceKind?, deviceID: String? = nil) {
        self.category = category
        self.pairingEnabled = pairingEnabled
        self.categoryKind = categoryKind
        self.deviceID = deviceID
    }

    /// Needs 14 bytes: subtype and length, status flags, 6 device ID bytes, category LE, GSN, config number, compat version.
    public static func parse(continuityPayload: Data) -> HomeKitBLEAdvertisement? {
        let b = Array(continuityPayload)
        guard b.count >= 14 else { return nil }
        let category = Int(b[8]) | Int(b[9]) << 8
        return HomeKitBLEAdvertisement(category: category, pairingEnabled: b[1] & 0x01 != 0, categoryKind: BonjourTypeCatalog.hapCategoryKind(category),
                                       deviceID: b[2..<8].map { String(format: "%02X", $0) }.joined(separator: ":"))
    }
}
