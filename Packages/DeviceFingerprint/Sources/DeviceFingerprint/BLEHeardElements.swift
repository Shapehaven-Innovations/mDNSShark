import Foundation

/// The newest value of every element one Bluetooth device has advertised, because iOS reports them spread over several frames.
public struct BLEHeardElements: Equatable, Sendable {
    /// One kind of element. What a sender alternates, such as Eddystone frames, has a key for each shape.
    public enum Key: Hashable, Sendable {
        case localName, cachedName, txPower, connectable
        /// UUIDs are in short form.
        case service(String), solicited(String), overflow(String), connectedService(String)
        case serviceData(String, shape: String?)
        case manufacturer(company: UInt16, type: UInt8?)
        /// Manufacturer data too short to hold a company ID.
        case shortManufacturerData
    }

    public struct Heard: Equatable, Sendable {
        public var value: Data
        public var firstAt, at: Date
        /// How often the value differed from the one before.
        public var changes: Int
        /// `Key.order`, kept because the elements of one frame are all as old and are sorted for every frame.
        let order: String
    }

    /// Everything held as one advertisement, with every company heard, the first one first.
    public struct Assembled: Sendable {
        public var fields: BLEAdvertisementFields
        public var companyIDs: [UInt16]
    }

    public typealias Element = (key: Key, value: Data)

    public static let maxElements = 64
    static let maxCountedKeys = 1_000

    public private(set) var elements: [Key: Heard] = [:]
    /// Keys the limit dropped, so one that returns in every frame is counted once.
    private var dropped: Set<Key> = []
    /// True once so many keys were dropped that no more are remembered, so `notKept` is the least it can be.
    public private(set) var isNotKeptCapped = false
    public var notKept: Int { isNotKeptCapped ? Self.maxCountedKeys : dropped.count }

    public init() {}

    /// True when a key is new or its value changed; `at` moves on every call.
    @discardableResult
    public mutating func add(_ fields: BLEAdvertisementFields, at date: Date) -> Bool { add(Self.elements(of: fields), at: date) }

    /// The same for a frame already taken apart, so that two stores can share the work.
    @discardableResult
    public mutating func add(_ new: [Element], at date: Date) -> Bool {
        var changed = false
        var added: [Element] = []
        for element in new {
            guard var held = elements[element.key] else {
                added.append(element)
                continue
            }
            held.at = max(held.at, date)
            if held.value != element.value {
                held.value = element.value
                held.changes += 1
                changed = true
            }
            elements[element.key] = held
        }
        for element in added where insert(Heard(value: element.value, firstAt: date, at: date, changes: 0, order: element.key.order), for: element.key) { changed = true }
        return changed
    }

    /// The newest value per key and the earliest `firstAt`; counts add up.
    public mutating func merge(_ other: BLEHeardElements) {
        for (key, theirs) in other.elements.sorted(by: { Self.isOlder($0, $1) }) {
            guard let mine = elements[key] else {
                insert(theirs, for: key)
                continue
            }
            var newest = theirs.at >= mine.at ? theirs : mine
            newest.firstAt = min(mine.firstAt, theirs.firstAt)
            newest.changes = mine.changes + theirs.changes + (mine.value == theirs.value ? 0 : 1)
            elements[key] = newest
        }
        for key in other.dropped where elements[key] == nil { drop(key) }
        isNotKeptCapped = isNotKeptCapped || other.isNotKeptCapped
    }

    /// At the limit the element heard longest ago makes room; when all are as new, the added one is dropped.
    @discardableResult
    private mutating func insert(_ heard: Heard, for key: Key) -> Bool {
        if elements.count >= Self.maxElements {
            let oldest = elements.lazy.filter { !$0.key.isSingle && $0.value.at < heard.at }.min { Self.isOlder($0, $1) }
            guard let oldest else {
                drop(key)
                return false
            }
            elements[oldest.key] = nil
            drop(oldest.key)
        }
        elements[key] = heard
        dropped.remove(key)
        return true
    }

    private mutating func drop(_ key: Key) {
        guard !isNotKeptCapped else { return }
        dropped.insert(key)
        if dropped.count == Self.maxCountedKeys { (isNotKeptCapped, dropped) = (true, []) }
    }

    private static func isOlder(_ a: (key: Key, value: Heard), _ b: (key: Key, value: Heard)) -> Bool {
        a.value.at != b.value.at ? a.value.at < b.value.at : a.value.order < b.value.order
    }
}

extension BLEHeardElements.Key {
    /// An element a device has one of. These few are never dropped for a list that grows.
    var isSingle: Bool {
        switch self {
        case .localName, .cachedName, .txPower, .connectable: return true
        default: return false
        }
    }

    /// A fixed order for elements heard at the same time.
    var order: String {
        switch self {
        case .localName: return "0"
        case .cachedName: return "1"
        case .txPower: return "2"
        case .connectable: return "3"
        case .service(let uuid): return "4 \(uuid)"
        case .solicited(let uuid): return "5 \(uuid)"
        case .overflow(let uuid): return "6 \(uuid)"
        case .connectedService(let uuid): return "6c \(uuid)"
        case let .serviceData(uuid, shape): return "7 \(uuid) \(shape ?? "")"
        case let .manufacturer(company, type): return String(format: "8 %04X %02X", company, type.map(Int.init) ?? 0x100)
        case .shortManufacturerData: return "9"
        }
    }
}

// MARK: Taking a frame apart

extension BLEHeardElements {
    /// Microsoft and Ruuvi put the kind of frame in the first payload byte.
    private static let companiesWithTypeByte: Set<UInt16> = [SwiftPairAdvertisement.companyID, 0x0499]

    public static func elements(of fields: BLEAdvertisementFields) -> [Element] {
        var result: [Element] = []
        if let name = fields.localName { result.append((.localName, Data(name.utf8))) }
        if let name = fields.cachedName { result.append((.cachedName, Data(name.utf8))) }
        if let power = fields.txPower { result.append((.txPower, Data(String(power).utf8))) }
        if let connectable = fields.isConnectable { result.append((.connectable, Data([connectable ? 1 : 0]))) }
        func list(_ uuids: [String], _ key: (String) -> Key) { for uuid in Set(uuids.map(BLEServiceNameTable.shortForm)) { result.append((key(uuid), Data())) } }
        list(fields.serviceUUIDs, Key.service)
        list(fields.solicitedServiceUUIDs, Key.solicited)
        list(fields.overflowServiceUUIDs, Key.overflow)
        list(fields.connectedServiceUUIDs, Key.connectedService)
        for (uuid, data) in fields.serviceData {
            let short = BLEServiceNameTable.shortForm(uuid)
            result.append((.serviceData(short, shape: shape(of: data, service: short)), data))
        }
        for item in fields.otherServiceData { result.append((.serviceData(item.uuid, shape: shape(of: item.data, service: item.uuid)), item.data)) }
        for data in [fields.manufacturerData].compactMap({ $0 }) + fields.otherManufacturerData { result += manufacturer(data) }
        return result
    }

    private static func shape(of data: Data, service: String) -> String? {
        let b = Array(data)
        switch service {
        case EddystoneFrame.serviceUUID: return b.first.map { String(format: "%02X", $0) }
        case "FCD2": return BLESensorDecoder.btHomeShape(b)
        case "FE95": return BLESensorDecoder.xiaomiShape(b)
        case FastPairAdvertisement.serviceUUID: return b.count == 3 ? "model" : "account"
        default: return nil
        }
    }

    private static func manufacturer(_ data: Data) -> [Element] {
        guard let (company, payload) = BLEAdvertisementFields.split(data) else { return [(.shortManufacturerData, data)] }
        if company == AppleContinuity.companyID {
            let (messages, rest) = AppleContinuity.records(in: payload)
            var order: [UInt8] = [], byType: [UInt8: Data] = [:]
            for message in messages {
                if byType[message.type] == nil { order.append(message.type) }
                byType[message.type, default: Data()].append(message.bytes)
            }
            return order.map { (.manufacturer(company: company, type: $0), byType[$0] ?? Data()) }
                + (rest.isEmpty && !messages.isEmpty ? [] : [(.manufacturer(company: company, type: nil), rest)])
        }
        return [(.manufacturer(company: company, type: companiesWithTypeByte.contains(company) ? payload.first : nil), payload)]
    }
}

// MARK: Putting the fields together again

extension BLEHeardElements {
    /// Every company heard, the first one first.
    public var companyIDs: [UInt16] {
        var first: [UInt16: Date] = [:]
        for case let (.manufacturer(company, _), heard) in elements { first[company] = min(first[company] ?? heard.firstAt, heard.firstAt) }
        return first.sorted { $0.value != $1.value ? $0.value < $1.value : $0.key < $1.key }.map(\.key)
    }

    /// The company that says most about the product: a chip maker only when there is no other.
    public static func mainCompany(_ ids: [UInt16]) -> UInt16? { ids.first { !BLEFrameHint.chipVendorCompanyIDs.contains($0) } ?? ids.first }

    /// Everything held as one advertisement. Further values of a company or UUID go to the `other` lists, newest first.
    public var fields: BLEAdvertisementFields { assembled.fields }

    public var assembled: Assembled {
        var fields = BLEAdvertisementFields()
        var services: [String] = [], solicited: [String] = [], overflow: [String] = [], connected: [String] = []
        var makers: [UInt16: [(type: UInt8?, value: Data)]] = [:]
        for (key, heard) in elements.sorted(by: { $0.value.at != $1.value.at ? $0.value.at > $1.value.at : $0.value.order < $1.value.order }) {
            switch key {
            case .localName: fields.localName = String(bytes: heard.value, encoding: .utf8)
            case .cachedName: fields.cachedName = String(bytes: heard.value, encoding: .utf8)
            case .txPower: fields.txPower = String(bytes: heard.value, encoding: .utf8).flatMap { Int($0) }
            case .connectable: fields.isConnectable = heard.value.first == 1
            case .service(let uuid): services.append(uuid)
            case .solicited(let uuid): solicited.append(uuid)
            case .overflow(let uuid): overflow.append(uuid)
            case .connectedService(let uuid): connected.append(uuid)
            case .serviceData(let uuid, _):
                if fields.serviceData[uuid] == nil { fields.serviceData[uuid] = heard.value } else { fields.otherServiceData.append(.init(uuid: uuid, data: heard.value)) }
            case let .manufacturer(company, type): makers[company, default: []].append((type, heard.value))
            case .shortManufacturerData: break
            }
        }
        (fields.serviceUUIDs, fields.solicitedServiceUUIDs, fields.overflowServiceUUIDs) = (services.sorted(), solicited.sorted(), overflow.sorted())
        fields.connectedServiceUUIDs = connected.sorted()
        let ids = companyIDs, main = Self.mainCompany(ids)
        var data = ([main].compactMap { $0 } + ids.filter { $0 != main }).flatMap { Self.payloads(makers[$0] ?? [], company: $0) }
        if let short = elements[.shortManufacturerData] { data.append(short.value) }
        fields.manufacturerData = data.first
        fields.otherManufacturerData = Array(data.dropFirst())
        return Assembled(fields: fields, companyIDs: ids)
    }

    /// Apple messages share one payload, as the device sends them; the reader expects HomeKit after the others.
    private static func payloads(_ parts: [(type: UInt8?, value: Data)], company: UInt16) -> [Data] {
        let head = Data([UInt8(company & 0xFF), UInt8(company >> 8)])
        guard company == AppleContinuity.companyID else { return parts.map { head + $0.value } }
        func rank(_ type: UInt8?) -> Int { type == nil ? 2 : type == AppleContinuityType.homeKit.rawValue ? 1 : 0 }
        return [(0...2).flatMap { wanted in parts.filter { rank($0.type) == wanted } }.reduce(head) { $0 + $1.value }]
    }
}
