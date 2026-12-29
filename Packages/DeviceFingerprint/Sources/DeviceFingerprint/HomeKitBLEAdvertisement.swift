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

    /// Needs 13 bytes: status flags, 6 device ID bytes, category LE, GSN, config number, compat version.
    public static func parse(continuityPayload: Data) -> HomeKitBLEAdvertisement? {
        let b = Array(continuityPayload)
        guard b.count >= 13 else { return nil }
        let category = Int(b[7]) | Int(b[8]) << 8
        return HomeKitBLEAdvertisement(category: category, pairingEnabled: b[0] & 0x01 != 0, categoryKind: BonjourTypeCatalog.hapCategoryKind(category),
                                       deviceID: BLESensorDecoder.address(b[1..<7]))
    }
}
