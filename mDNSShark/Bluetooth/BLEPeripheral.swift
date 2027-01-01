import Foundation
import DeviceFingerprint

extension BLEKind {
    /// The LAN device chip this kind shares an icon and label with, or nil when it has none.
    var deviceType: DeviceType? {
        switch self {
        case .smartHome: return .smartHome
        case .audio, .earbuds: return .audio
        case .computer: return .computer
        case .tv: return .tv
        case .camera: return .camera
        case .printer: return .printer
        default: return nil
        }
    }
}

/// A stable-enough identity for one advertiser, used to join sightings under rotating identifiers.
struct BLEFingerprint: Hashable {
    enum Key: Hashable {
        case matter(vendorID: UInt16, productID: UInt16, discriminator: UInt16)
        case fastPair(UInt32)
        case name(String, companyID: UInt16?)
    }

    let key: Key

    /// Equal keys match. Equal names match when they share a company or one side has none, because a device
    /// sends its companies in different frames (Bose: manufacturer data under one identifier, Fast Pair under another).
    func matches(_ other: BLEFingerprint, companies: [UInt16], otherCompanies: [UInt16]) -> Bool {
        guard case let .name(a, _) = key, case let .name(b, _) = other.key else { return key == other.key }
        return a == b && (companies.isEmpty || otherCompanies.isEmpty || companies.contains(where: otherCompanies.contains))
    }

    /// Matter IDs with the discriminator first, then a Fast Pair model, then the sanitized name; nil when none exists.
    init?(parsed: BLEParsedAdvertisement) {
        if let m = parsed.matter {
            key = .matter(vendorID: m.vendorID, productID: m.productID, discriminator: m.discriminator)
        } else if let model = parsed.fastPair?.modelID {
            key = .fastPair(model)
        } else if let name = parsed.displayName {
            key = .name(name, companyID: parsed.companyID)
        } else {
            return nil
        }
    }
}

enum BLEDistance: String {
    case near, mid, far

    var label: String {
        switch self {
        case .near: return "Near"
        case .mid: return "Mid"
        case .far: return "Far"
        }
    }

    static func from(rssi: Int) -> BLEDistance {
        if rssi >= -60 { return .near }
        if rssi >= -80 { return .mid }
        return .far
    }
}

enum BLELifecycle: Equatable {
    case live, dim, expired

    static let dimAfter: TimeInterval = 60
    /// Unsaved rows are pruned at this age; saved rows are never pruned and show as their saved entry instead.
    static let dropAfter: TimeInterval = 120

    /// `markedStale` (a new scan started) forces at least `.dim`.
    static func of(lastSeen: Date, now: Date, markedStale: Bool) -> BLELifecycle {
        let age = now.timeIntervalSince(lastSeen)
        if age >= dropAfter { return .expired }
        if age >= dimAfter || markedStale { return .dim }
        return .live
    }
}

struct RSSIRingBuffer: Equatable {
    static let capacity = 120
    private(set) var samples: [Int]
    /// Readings taken, those no longer held included.
    private(set) var total = 0
    /// What sorting uses, so the order follows a device that moves.
    var recent: ArraySlice<Int> { samples.suffix(32) }

    init() { samples = [] }

    mutating func append(_ value: Int) {
        samples.append(value)
        total += 1
        if samples.count > Self.capacity { samples.removeFirst(samples.count - Self.capacity) }
    }
}

struct BLESighting: Equatable {
    /// What CoreBluetooth reports when it has no signal strength.
    static let noReading = 127

    var identifier: UUID
    var fields: BLEAdvertisementFields
    var rssi: Int
    var at: Date
    /// True for a device iOS is connected to, which was listed and not heard.
    var isConnected = false
}

/// What a user-initiated GATT read returned. Every field is optional.
struct BLEDeviceInfo: Equatable, Codable {
    var manufacturer: String?
    var model: String?
    var firmware: String?
    var batteryPercent: Int?
    /// One Heart Rate Measurement heard during the read; nil when the device has none or reports 0 (not worn).
    var heartRateBPM: Int?

    var isEmpty: Bool { manufacturer == nil && model == nil && firmware == nil && batteryPercent == nil && heartRateBPM == nil }
}

enum BLEReadError: Error, Equatable {
    case notFound, connectFailed, timedOut, noServices, poweredOff, busy, notOffered
}

enum BLEReadState: Equatable {
    case idle, reading, done, failed(BLEReadError)
}

/// When one CoreBluetooth identifier joined a row and when it was last heard.
struct IdentifierTrace: Equatable {
    var joinedAt: Date
    var lastSeen: Date
    var lastRSSI: Int
    /// True once a frame under this identifier carried a company ID.
    var hadCompany: Bool = false
    /// The device's own address as last sent under this identifier; in memory only.
    var address: String?
    /// When iOS last listed it as connected in this scan.
    var connectedAt: Date?
    /// False while the identifier is known only from a connection.
    var hasAdvertised = true
}

struct BLEPeripheral: Identifiable, Equatable {
    /// Session-local row id; CoreBluetooth identifiers live in `identifierTraces`.
    let id: UUID
    var identifierTraces: [UUID: IdentifierTrace]
    /// Read from `allHeard`, with the sensor values and battery level that are recent.
    var parsed: BLEParsedAdvertisement
    /// Everything in `allHeard` as one advertisement.
    var fields: BLEAdvertisementFields
    var rssi: Int
    var rssiHistory: RSSIRingBuffer
    var firstSeen: Date
    /// Wall-clock time of the latest sighting.
    var lastSeen: Date
    /// The time aging counts from; it moves forward over app-inactive time, `lastSeen` never does.
    var agingAnchor: Date
    var markedStale: Bool
    var savedID: UUID?
    var deviceInfo: BLEDeviceInfo?
    var readState: BLEReadState
    /// The identifier that joined most recently, kept because two joins can share one timestamp.
    var lastJoined: UUID? = nil
    /// When `parsed.sensor` and `parsed.earbudBattery` were last heard; other frames of the device do not carry them.
    var sensorAt: Date?
    /// When each sensor value was last heard, by label, because one frame may carry only some of them.
    var valuesAt: [String: Date] = [:]
    var batteryAt: Date?
    /// What each identifier sent, so a split gives every device its own.
    var heard: [UUID: BLEHeardElements] = [:]
    /// All of `heard` together, which is what the row shows.
    var allHeard = BLEHeardElements()
    /// The latest `connectedAt` of its identifiers.
    var connectedAt: Date?
    /// The audio route or controller this device is, and when that was read.
    var system: [SystemConnection] = []
    var systemAt: Date?
    /// When a signal strength was last measured.
    var signalAt: Date?

    /// True for an audio device or controller that only the system told about.
    var isSystemOnly: Bool { identifierTraces.isEmpty }
    /// False when iOS lists the device as connected and it was not heard in this scan.
    var hasSignal: Bool {
        guard let listed = [connectedAt, systemAt].compactMap({ $0 }).min() else { return true }
        return signalAt.map { $0 >= listed } ?? false
    }
    /// "Connected to this iPhone" and the like, in place of a signal strength the device does not send.
    var connectionTexts: [String] {
        let base = "Connected to this iPhone"
        return (connectedAt == nil ? [] : [base]) + (system.contains { $0.kind == .audio } ? ["\(base) (audio)"] : [])
            + (system.contains { $0.kind == .controller } ? ["\(base) (game controller)"] : [])
    }

    var identifiers: Set<UUID> { Set(identifierTraces.keys) }
    /// The identifier that joined last, the one a rotation would have moved to.
    var newestIdentifier: UUID? {
        if let lastJoined, identifierTraces[lastJoined] != nil { return lastJoined }
        return identifierTraces.max { a, b in
            a.value.joinedAt != b.value.joinedAt ? a.value.joinedAt < b.value.joinedAt : a.key.uuidString < b.key.uuidString
        }?.key
    }

    var displayName: String {
        if let name = parsed.displayName { return name }
        if let model = deviceInfo?.model, !model.isEmpty {
            if let marketing = BLEServiceNameTable.bundledAppleModels.name(forUUID: model) { return marketing }
            let maker = deviceInfo?.manufacturer.flatMap(BLEDisplayName.shortCompany)
            return [maker, model].compactMap { $0 }.joined(separator: " ")
        }
        // Not part of the fingerprint: two PCs of one type must stay two rows.
        if let label = parsed.cdp?.deviceTypeLabel { return label }
        if let model = parsed.continuityModelHint { return model }
        if let hint = parsed.hint { return hint.label }
        let chipVendor = parsed.companyID.map(BLEFrameHint.chipVendorCompanyIDs.contains) ?? false
        let title = BLEDisplayName.fallbackTitle(company: chipVendor ? nil : parsed.companyName, typeLabel: typeLabel,
                                                 isTyped: kind != .unknown)
        guard title.hasPrefix(BLEDisplayName.unnamed) else { return title }
        let suffix = newestIdentifier.map { String($0.uuidString.prefix(4)) } ?? ""
        if kind != .unknown { return "Bluetooth \(typeLabel.lowercased()) \(suffix)".trimmingCharacters(in: .whitespaces) }
        // Connectable, no company, no data, TX power 12 or 24 dBm: the pattern iPhones and iPads showed (inferred, weak).
        if fields.isConnectable == true, parsed.companyID == nil, parsed.serviceUUIDs.isEmpty, fields.serviceData.isEmpty,
           [12, 24].contains(fields.txPower ?? 0) {
            return "Possibly Apple device"
        }
        return "Bluetooth device \(suffix)".trimmingCharacters(in: .whitespaces)
    }
    var fingerprint: BLEFingerprint? { BLEFingerprint(parsed: parsed) }

    /// The decoded values with the time their element was last heard, which moves without a new parse.
    var details: [BLEDetail] {
        parsed.details.map { detail in
            var detail = detail
            detail.heardAt = detail.source.flatMap { allHeard.elements[$0]?.at }
            return detail
        }
    }

    /// True when a fingerprint and the companies heard with it may be this device's.
    func matches(_ other: BLEFingerprint, companies: [UInt16]) -> Bool {
        fingerprint?.matches(other, companies: parsed.companies.map(\.id), otherCompanies: companies) ?? false
    }
    var distance: BLEDistance { BLEDistance.from(rssi: rssi) }

    /// Mean of the recent readings, so the closest-first order does not jump on every advertisement; a row with no reading uses its floor value.
    var smoothedRSSI: Double {
        let samples = rssiHistory.recent
        return samples.isEmpty ? Double(rssi) : Double(samples.reduce(0, +)) / Double(samples.count)
    }
    /// The advertised kind, or the kind of an Apple model read from the device when the advertisement named none.
    var kind: BLEKind {
        if [.unknown, .phone].contains(parsed.kind), let name = parsed.displayName, TVHint.isTV(name) { return .tv }
        if parsed.kind != .unknown { return parsed.kind }
        if let first = system.first { return first.kind == .audio ? .audio : .inputDevice }
        let model = deviceInfo?.model ?? ""
        if model.hasPrefix("iPhone") || model.hasPrefix("iPad") { return .phone }
        if model.hasPrefix("Mac") { return .computer }
        if model.hasPrefix("Watch") { return .wearable }
        if model.hasPrefix("AppleTV") { return .tv }
        if model.hasPrefix("AudioAccessory") { return .audio }
        return .unknown
    }
    /// Why the row has its kind, when that is known.
    var kindReason: String? {
        if let reason = parsed.kindReason { return reason }
        return parsed.kind == .unknown ? system.first.map { $0.kind == .audio ? "Your iPhone uses it for audio" : "Your iPhone uses it as a game controller" } : nil
    }
    var icon: String { kind.deviceType?.symbol ?? kind.symbol }
    var typeLabel: String { kind.deviceType?.label ?? kind.label }

    func lifecycle(now: Date) -> BLELifecycle {
        BLELifecycle.of(lastSeen: agingAnchor, now: now, markedStale: markedStale)
    }
}

extension BLEPeripheral {
    /// Builds a row whose identifiers all joined at `firstSeen` and were last heard at `lastSeen`.
    init(id: UUID, identifiers: Set<UUID>, parsed: BLEParsedAdvertisement, fields: BLEAdvertisementFields, rssi: Int,
         rssiHistory: RSSIRingBuffer, firstSeen: Date, lastSeen: Date, markedStale: Bool, savedID: UUID?,
         deviceInfo: BLEDeviceInfo?, readState: BLEReadState) {
        let trace = IdentifierTrace(joinedAt: firstSeen, lastSeen: lastSeen, lastRSSI: rssi)
        var heard = BLEHeardElements()
        heard.add(fields, at: lastSeen)
        self.init(id: id, identifierTraces: Dictionary(uniqueKeysWithValues: identifiers.map { ($0, trace) }),
                  parsed: parsed, fields: fields, rssi: rssi, rssiHistory: rssiHistory, firstSeen: firstSeen,
                  lastSeen: lastSeen, agingAnchor: lastSeen, markedStale: markedStale, savedID: savedID,
                  deviceInfo: deviceInfo, readState: readState,
                  heard: Dictionary(uniqueKeysWithValues: identifiers.map { ($0, heard) }), allHeard: heard)
    }
}
