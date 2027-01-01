import Foundation

public enum AppleContinuityType: UInt8, CaseIterable, Sendable {
    case iBeacon = 0x02, airDrop = 0x05, homeKit = 0x06, proximityPairing = 0x07, heySiri = 0x08
    case airPlayTarget = 0x09, airPlaySource = 0x0A, magicSwitch = 0x0B, handoff = 0x0C
    case tetheringTarget = 0x0D, tetheringSource = 0x0E, nearbyAction = 0x0F, nearbyInfo = 0x10, findMy = 0x12

    public var label: String {
        switch self {
        case .iBeacon: return "iBeacon"
        case .airDrop: return "AirDrop"
        case .homeKit: return "HomeKit"
        case .proximityPairing: return "Proximity Pairing"
        case .heySiri: return "Hey Siri"
        case .airPlayTarget: return "AirPlay target"
        case .airPlaySource: return "AirPlay source"
        case .magicSwitch: return "Magic Switch"
        case .handoff: return "Handoff"
        case .tetheringTarget: return "Tethering target"
        case .tetheringSource: return "Tethering source"
        case .nearbyAction: return "Nearby Action"
        case .nearbyInfo: return "Nearby Info"
        case .findMy: return "Find My"
        }
    }
}

public struct AppleContinuityMessage: Equatable, Sendable {
    public var rawType: UInt8
    public var type: AppleContinuityType?
    public var payload: Data

    public init(rawType: UInt8, type: AppleContinuityType?, payload: Data) {
        self.rawType = rawType
        self.type = type
        self.payload = payload
    }
}

public enum AppleContinuity {
    public static let companyID: UInt16 = 0x004C

    /// Walks type, length, payload records; a truncated record ends the walk.
    public static func messages(in manufacturerPayload: Data) -> [AppleContinuityMessage] {
        walk(Array(manufacturerPayload)).messages.map { AppleContinuityMessage(rawType: $0[0], type: AppleContinuityType(rawValue: $0[0]), payload: Data($0.dropFirst(2))) }
    }

    /// The same messages as whole records, and the bytes at the end that form none.
    static func records(in manufacturerPayload: Data) -> (messages: [(type: UInt8, bytes: Data)], rest: Data) {
        var (messages, rest) = walk(Array(manufacturerPayload))
        // A cut HomeKit record would take in whatever follows it, so it is kept with the rest.
        if let last = messages.last, last[0] == AppleContinuityType.homeKit.rawValue, last.count < 15 { rest = messages.removeLast() + rest }
        return (messages.map { ($0[0], Data($0)) }, Data(rest))
    }

    private static func walk(_ b: [UInt8]) -> (messages: [[UInt8]], rest: [UInt8]) {
        var result: [[UInt8]] = []
        var i = 0
        while i + 2 <= b.count {
            // HomeKit packs a subtype into the top three bits; its record has at least 13 bytes and comes last.
            let length = b[i] == AppleContinuityType.homeKit.rawValue ? min(max(Int(b[i + 1] & 0x1F), 13), b.count - i - 2) : Int(b[i + 1])
            guard i + 2 + length <= b.count else { break }
            result.append(Array(b[i..<(i + 2 + length)]))
            i += 2 + length
        }
        return (result, Array(b[i...]))
    }

    /// Model hints from public observation of Proximity Pairing codes; each value is a model hint, checked on device in the Task 15 checklist.
    public static let proximityPairingModels: [UInt16: String] = [
        0x0220: "AirPods", 0x0F20: "AirPods (2nd generation)", 0x1320: "AirPods (3rd generation)",
        0x0E20: "AirPods Pro", 0x1420: "AirPods Pro (2nd generation)", 0x0A20: "AirPods Max",
        0x0520: "BeatsX", 0x0620: "Beats Solo3", 0x0920: "Beats Studio3", 0x0B20: "Powerbeats Pro", 0x1020: "Beats Flex",
    ]

    /// The model code is the big endian UInt16 at payload bytes 1 and 2.
    public static func proximityPairingModelHint(_ payload: Data) -> String? {
        let b = Array(payload)
        guard b.count >= 3 else { return nil }
        let code = UInt16(b[1]) << 8 | UInt16(b[2])
        return BLEServiceNameTable.bundledAppleProximity.name(forUUID: String(format: "%04X", code)) ?? proximityPairingModels[code]
    }
}
