import Foundation

/// Service data under its UUID in short form.
public struct BLEServiceDataItem: Equatable, Sendable {
    public var uuid: String
    public var data: Data

    public init(uuid: String, data: Data) {
        self.uuid = uuid
        self.data = data
    }
}

/// The decoded fields of one Bluetooth LE advertisement, as the OS reports them.
public struct BLEAdvertisementFields: Equatable, Sendable {
    public var localName: String?
    public var manufacturerData: Data?
    public var serviceUUIDs: [String]
    public var serviceData: [String: Data]
    public var txPower: Int?
    public var isConnectable: Bool?
    /// The name the OS cached for the peripheral, kept apart from `localName` so the advertisement log stays literal.
    public var cachedName: String?
    /// Services the peripheral asks a central to host (short form), for example the Apple Notification Center Service.
    public var solicitedServiceUUIDs: [String]
    /// Services iOS lists apart because the advertisement had no room for them. Apple calls the list best effort.
    public var overflowServiceUUIDs: [String] = []
    /// Services of a device this phone is connected to, as iOS lists them. The device need not advertise them.
    public var connectedServiceUUIDs: [String] = []
    /// Further values of fields put together from several frames, newest first; empty for a single frame.
    public var otherManufacturerData: [Data] = []
    public var otherServiceData: [BLEServiceDataItem] = []

    public init(localName: String? = nil, manufacturerData: Data? = nil, serviceUUIDs: [String] = [], serviceData: [String: Data] = [:], txPower: Int? = nil, isConnectable: Bool? = nil, cachedName: String? = nil, solicitedServiceUUIDs: [String] = [], overflowServiceUUIDs: [String] = []) {
        self.overflowServiceUUIDs = overflowServiceUUIDs
        self.solicitedServiceUUIDs = solicitedServiceUUIDs
        self.cachedName = cachedName
        self.localName = localName
        self.manufacturerData = manufacturerData
        self.serviceUUIDs = serviceUUIDs
        self.serviceData = serviceData
        self.txPower = txPower
        self.isConnectable = isConnectable
    }

    /// The first two manufacturer data bytes, little endian.
    public var companyID: UInt16? { manufacturerData.flatMap(Self.split)?.company }

    /// The manufacturer data after the company ID.
    public var manufacturerPayload: Data? { manufacturerData.flatMap(Self.split)?.payload }

    static func split(_ data: Data) -> (company: UInt16, payload: Data)? {
        guard data.count >= 2 else { return nil }
        let b = Array(data.prefix(2))
        return (UInt16(b[0]) | UInt16(b[1]) << 8, Data(data.dropFirst(2)))
    }
}
