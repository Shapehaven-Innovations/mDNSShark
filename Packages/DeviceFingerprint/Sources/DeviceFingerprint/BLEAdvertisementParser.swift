import Foundation

public struct BLECompany: Equatable, Hashable, Sendable {
    public var id: UInt16
    /// Nil when the ID is not in the Bluetooth SIG list.
    public var name: String?

    public init(id: UInt16, name: String?) {
        self.id = id
        self.name = name
    }
}

/// An identity a device sends in its frames, which stays when its Bluetooth address rotates.
public struct BLEFrameIdentity: Hashable, Sendable {
    /// A HomeKit device ID looks like a hardware address but is random, so no maker can be read from it.
    public enum Kind: Sendable { case hardwareAddress, homeKitID }
    public var kind: Kind
    public var value: String

    public init(kind: Kind, value: String) {
        self.kind = kind
        self.value = value
    }
}

public struct BLEParsedAdvertisement: Equatable, Sendable {
    public var names: BLENames
    public var displayName: String? { names.shown }
    /// Every company whose data was heard, the first one first.
    public var companies: [BLECompany]
    /// The company that says most about the product, one of `companies`.
    public var companyID: UInt16?
    public var companyName: String?
    public var serviceUUIDs: [String]
    /// Services the device asks for, and those iOS lists as overflow. They never decide the type.
    public var solicited: [String]
    public var overflow: [String]
    /// What iOS lists for a device this phone is connected to. These count for the type like advertised ones.
    public var connectedServices: [String]
    /// Names of the services in the four lists, where one is known.
    public var serviceNames: [String: String]
    public var matter: MatterBLEAdvertisement?
    /// One per kind of frame, newest first.
    public var eddystone: [EddystoneFrame]
    public var fastPair: FastPairAdvertisement?
    public var swiftPair: SwiftPairAdvertisement?
    public var continuity: [AppleContinuityMessage]
    public var continuityModelHint: String?
    public var homeKit: HomeKitBLEAdvertisement?
    public var kind: BLEKind
    public var kindReason: String?
    public var cdp: CDPBeacon? = nil
    public var hint: BLEFrameHint? = nil
    public var sensor: BLESensorReading?
    public var earbudBattery: EarbudBattery?
    /// Values decoded from single frames, each with its source.
    public var details: [BLEDetail] = []

    /// An identifier the device itself sends and keeps when its Bluetooth address rotates. In memory only, never written to disk.
    public var stableAddress: String?
    /// The same identities with their kind, each one sent.
    public var frameIdentities: [BLEFrameIdentity] = []
}

/// Everything a kind may be decided from.
public struct BLEClassifierInput: Sendable {
    public var names: [String]
    public var companies: [(id: UInt16, payload: [UInt8])]
    /// Advertised services and the UUIDs of service data, in short form.
    public var services, solicited: Set<String>
    public var serviceData: [(uuid: String, data: Data)]
    public var matter: MatterBLEAdvertisement?
    public var eddystone: [EddystoneFrame]
    public var continuity: [AppleContinuityMessage]
    public var homeKit: HomeKitBLEAdvertisement?
}

/// Turns one advertisement into decoded frames and an inferred kind. Pure apart from the bundled tables.
public struct BLEAdvertisementParser: Sendable {
    private let companies: BLECompanyTable
    private let services: BLEServiceNameTable
    private let members: BLEServiceNameTable

    public init(companies: BLECompanyTable = .bundled, services: BLEServiceNameTable = .bundled, members: BLEServiceNameTable = .bundledMembers) {
        self.members = members
        self.companies = companies
        self.services = services
    }

    /// One frame on its own.
    public func parse(_ fields: BLEAdvertisementFields) -> BLEParsedAdvertisement { parse(fields, companyIDs: [fields.companyID].compactMap { $0 }) }

    /// Everything held of a device. The type does not depend on the order the frames came in.
    public func parse(_ heard: BLEHeardElements) -> BLEParsedAdvertisement { parse(heard.assembled) }

    /// The same for fields already put together, so the caller can keep them.
    public func parse(_ heard: BLEHeardElements.Assembled) -> BLEParsedAdvertisement { parse(heard.fields, companyIDs: heard.companyIDs) }

    private func parse(_ fields: BLEAdvertisementFields, companyIDs: [UInt16]) -> BLEParsedAdvertisement {
        let uuids = Array(Set(fields.serviceUUIDs.map(BLEServiceNameTable.shortForm))).sorted()
        let solicited = Array(Set(fields.solicitedServiceUUIDs.map(BLEServiceNameTable.shortForm))).sorted()
        let overflow = Array(Set(fields.overflowServiceUUIDs.map(BLEServiceNameTable.shortForm))).sorted()
        let connected = Array(Set(fields.connectedServiceUUIDs.map(BLEServiceNameTable.shortForm))).sorted()
        var names: [String: String] = [:]
        for uuid in uuids + solicited + overflow + connected { if let n = services.name(forUUID: uuid) ?? members.name(forUUID: uuid) { names[uuid] = n } }

        var data: [String: Data] = [:]
        for (key, value) in fields.serviceData { data[BLEServiceNameTable.shortForm(key)] = value }
        func values(_ uuid: String) -> [Data] { [data[uuid]].compactMap { $0 } + fields.otherServiceData.filter { $0.uuid == uuid }.map(\.data) }
        let matter = values(MatterBLEAdvertisement.serviceUUID).lazy.compactMap { MatterBLEAdvertisement.parse(serviceData: $0) }.first
        let eddystone = values(EddystoneFrame.serviceUUID).compactMap { EddystoneFrame.parse(serviceData: $0) }
        let fastPairs = values(FastPairAdvertisement.serviceUUID).compactMap { FastPairAdvertisement.parse(serviceData: $0) }
        let fastPair = fastPairs.first { $0.modelID != nil } ?? fastPairs.first

        let makers = ([fields.manufacturerData].compactMap { $0 } + fields.otherManufacturerData).compactMap(BLEAdvertisementFields.split)
        func payloads(_ company: UInt16) -> [Data] { makers.filter { $0.company == company }.map(\.payload) }
        let continuity = payloads(AppleContinuity.companyID).flatMap { AppleContinuity.messages(in: $0) }
        let swiftPair = payloads(SwiftPairAdvertisement.companyID).lazy.compactMap { SwiftPairAdvertisement.parse(manufacturerPayload: $0) }.first
        let cdp = payloads(SwiftPairAdvertisement.companyID).lazy.compactMap { CDPBeacon.parse(manufacturerPayload: $0) }.first
        let homeKit = continuity.first { $0.type == .homeKit }.flatMap { HomeKitBLEAdvertisement.parse(continuityPayload: $0.payload) }
        let hint = continuity.first { $0.type == .proximityPairing }.flatMap { AppleContinuity.proximityPairingModelHint($0.payload) }

        let (newest, older) = readings(data, others: fields.otherServiceData, makers: makers, name: fields.localName ?? fields.cachedName)
        // A maker's data can complete a service data frame, so a reading with an address is the better one.
        let sensor = newest.first { $0.hardwareAddress != nil } ?? newest.first ?? older.first
        let addresses = (newest + older).compactMap(\.hardwareAddress).reduce(into: [String]()) { if !$0.contains($1) { $0.append($1) } }
        let battery = values(FastPairAdvertisement.serviceUUID).lazy.compactMap { EarbudBattery.fastPair(serviceData: $0) }.first
            ?? continuity.first { $0.type == .proximityPairing }.flatMap { EarbudBattery.appleProximity($0.payload) }

        let companyPayloads = makers.map { (id: $0.company, payload: Array($0.payload)) }
        // Service data keys count as advertised services for classification; the shown list stays literal.
        let keys = Set(uuids + data.keys + connected)
        var frameHint = BLEFrameHint.hint(keys: keys, serviceData: data, solicited: Set(solicited), companies: companyPayloads,
                                          memberOwner: { self.members.name(forUUID: $0) })
        if let product = sensor?.product {
            frameHint = BLEFrameHint(label: product, kind: .smartHome, reason: "Sends a \(sensor?.format ?? "") frame for this product")
        } else if frameHint == nil, let sensor {
            frameHint = BLEFrameHint(label: "\(sensor.format) device", kind: .smartHome, reason: "Sends a \(sensor.format) frame")
        } else if frameHint?.label ?? "Google device" == "Google device", fastPair != nil, fastPair?.modelID == nil {
            // Google owns the service ID, not the device, so a known maker names it better.
            let isMakerKnown = companyIDs.contains { companies.name(for: $0) != nil && !BLEFrameHint.chipVendorCompanyIDs.contains($0) }
            frameHint = isMakerKnown ? nil : BLEFrameHint(label: "Fast Pair device", kind: .unknown, reason: "Sends a Google Fast Pair frame while not in pairing mode")
        }
        let otherData = fields.otherServiceData.map { (uuid: $0.uuid, data: $0.data) }
        var (kind, reason) = Self.classify(BLEClassifierInput(
            names: [fields.localName, swiftPair?.displayName, fields.cachedName].compactMap { $0 }, companies: companyPayloads, services: keys, solicited: Set(solicited),
            serviceData: data.map { (uuid: $0.key, data: $0.value) } + otherData, matter: matter, eddystone: eddystone, continuity: continuity, homeKit: homeKit))
        if kind == .findMy, let status = Self.findMyClass(continuity) {
            let classes = ["an Apple device", "an AirTag", "a third party accessory", "AirPods"]
            reason = "Sends an Apple Find My message; its status byte suggests \(classes[status]) (inferred)"
        }
        if kind == .unknown, let frameHint { (kind, reason) = (frameHint.kind, frameHint.reason) }
        // The reasons speak of advertising, which a connected device may not do.
        if !connected.isEmpty, uuids.isEmpty, data.isEmpty, let text = reason, text.hasPrefix("Advertises") { reason = "Offers" + text.dropFirst("Advertises".count) }
        let companyID = BLEHeardElements.mainCompany(companyIDs)
        return BLEParsedAdvertisement(
            names: BLENames(advertised: BLEDisplayName.sanitized(fields.localName), cached: BLEDisplayName.sanitized(fields.cachedName), swiftPair: swiftPair?.displayName),
            companies: companyIDs.map { BLECompany(id: $0, name: companies.name(for: $0)) },
            companyID: companyID, companyName: companyID.flatMap { companies.name(for: $0) },
            serviceUUIDs: uuids, solicited: solicited, overflow: overflow, connectedServices: connected, serviceNames: names, matter: matter, eddystone: eddystone, fastPair: fastPair,
            swiftPair: swiftPair, continuity: continuity, continuityModelHint: hint, homeKit: homeKit,
            kind: kind, kindReason: reason, cdp: cdp, hint: frameHint, sensor: sensor, earbudBattery: battery,
            stableAddress: sensor?.hardwareAddress ?? homeKit?.deviceID,
            frameIdentities: addresses.map { BLEFrameIdentity(kind: .hardwareAddress, value: $0) }
                + (homeKit?.deviceID.map { [BLEFrameIdentity(kind: .homeKitID, value: $0)] } ?? []))
    }

    /// What the newest data of each kind reads as, with each maker's data, and what the older frames a device alternates with do.
    private func readings(_ data: [String: Data], others: [BLEServiceDataItem], makers: [(company: UInt16, payload: Data)], name: String?)
        -> (newest: [BLESensorReading], older: [BLESensorReading]) {
        func read(_ data: [String: Data], _ maker: (company: UInt16, payload: Data)?) -> BLESensorReading? {
            BLESensorDecoder.reading(serviceData: data, companyID: maker?.company, manufacturerPayload: maker?.payload, localName: name)
        }
        return (makers.isEmpty ? [read(data, nil)].compactMap { $0 } : makers.compactMap { read(data, $0) },
                others.compactMap { read([$0.uuid: $0.data], nil) })
    }

    /// Bits 4 and 5 of the status give the device class (AirGuard). Inferred from open source, not Apple documentation.
    private static func findMyClass(_ continuity: [AppleContinuityMessage]) -> Int? {
        continuity.first { $0.type == .findMy }?.payload.first.map { Int(($0 >> 4) & 0x03) }
    }

    /// First hit wins; `.unknown` carries no reason. Only evidence that names one product category sets a kind.
    public static func classify(_ input: BLEClassifierInput) -> (kind: BLEKind, reason: String?) {
        let matter = input.matter, homeKit = input.homeKit, uuids = input.services
        if matter != nil { return (.smartHome, "Advertises a Matter commissioning service") }
        if let homeKit {
            switch homeKit.categoryKind {
            case .camera: return (.camera, "Advertises a HomeKit camera category")
            case .audio: return (.audio, "Advertises a HomeKit audio category")
            case .tv: return (.tv, "Advertises a HomeKit television category")
            default: return (.smartHome, "Advertises a HomeKit accessory")
            }
        }
        let types = Set(input.continuity.compactMap(\.type))
        if types.contains(.proximityPairing) { return (.earbuds, "Sends Apple Proximity Pairing data") }
        if types.contains(.magicSwitch) { return (.wearable, "Sends Apple Magic Switch data") }
        // A Mac or iPhone can send a Find My frame between its usual ones, and it stays what it is.
        let isAppleDevice = findMyClass(input.continuity) == 0 && input.continuity.contains { $0.type != .findMy }
        if types.contains(.findMy), !isAppleDevice { return (.findMy, "Sends an Apple Find My message") }
        if types.contains(.iBeacon) { return (.beacon, "Sends an iBeacon frame") }
        if input.eddystone.contains(where: { if case .findHub = $0 { true } else { false } }) { return (.tracker, "Sends a Google Find Hub frame") }
        if input.eddystone.contains(where: { if case .unknown = $0 { false } else { true } }) { return (.beacon, "Sends an Eddystone frame") }
        if uuids.contains("1812") { return (.inputDevice, "Advertises the Human Interface Device service") }
        if uuids.contains("180D") { return (.health, "Advertises the Heart Rate service") }
        if uuids.contains("1809") { return (.health, "Advertises the Health Thermometer service") }
        if uuids.contains("1810") { return (.health, "Advertises the Blood Pressure service") }
        if uuids.contains("181D") { return (.health, "Advertises the Weight Scale service") }
        // Further SIG-assigned services, each named by the Bluetooth SIG for one product category.
        let healthServices = ["1808": "Glucose", "181F": "Continuous Glucose Monitoring", "1822": "Pulse Oximeter",
                              "183A": "Insulin Delivery", "181B": "Body Composition", "1854": "Hearing Access"]
        if let id = healthServices.keys.sorted().first(where: uuids.contains) { return (.health, "Advertises the \(healthServices[id]!) service") }
        if uuids.contains("184E") { return (.audio, "Advertises the Audio Stream Control service") }
        if uuids.contains("1850") { return (.audio, "Advertises the Published Audio Capabilities service") }
        if uuids.contains("FEED") || uuids.contains("FEEC") { return (.tracker, "Advertises the Tile tracker service") }
        return (.unknown, nil)
    }
}
