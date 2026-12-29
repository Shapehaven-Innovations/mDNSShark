import Foundation

/// Battery levels earbuds broadcast in plain text. A nil level was not sent or is unknown.
public struct EarbudBattery: Equatable, Sendable {
    public struct Level: Equatable, Sendable {
        public var percent: Int
        public var isCharging: Bool

        public init(percent: Int, isCharging: Bool = false) {
            self.percent = percent
            self.isCharging = isCharging
        }
    }

    /// Left and right only when the format names the side; Apple swaps them, so its two buds are listed without one.
    public var buds: [Level]
    public var namesSides: Bool
    public var caseLevel: Level?
    /// True when the layout is known from observation only, not from the maker.
    public var isInferred: Bool

    public init?(buds: [Level?], namesSides: Bool, caseLevel: Level?, isInferred: Bool = false) {
        guard buds.contains(where: { $0 != nil }) || caseLevel != nil else { return nil }
        self.buds = buds.compactMap { $0 }
        self.namesSides = namesSides && self.buds.count == 2
        self.caseLevel = caseLevel
        self.isInferred = isInferred
    }

    /// Google Fast Pair, not in pairing mode: flags, account key filter, salt, then a battery field.
    /// https://developers.google.com/nearby/fast-pair/specifications/extensions/batterynotification
    public static func fastPair(serviceData: Data) -> EarbudBattery? {
        let b = Array(serviceData)
        guard b.count > 3, b[0] == 0 else { return nil }
        var i = 1
        while i < b.count {
            let length = Int(b[i] >> 4), type = b[i] & 0x0F
            guard i + 1 + length <= b.count else { return nil }
            if type == 3 || type == 4, length == 3 {
                let levels = b[(i + 1)...(i + 3)].map { byte in
                    byte & 0x7F <= 100 ? Level(percent: Int(byte & 0x7F), isCharging: byte & 0x80 != 0) : nil
                }
                return EarbudBattery(buds: Array(levels[0..<2]), namesSides: true, caseLevel: levels[2])
            }
            i += 1 + length
        }
        return nil
    }

    /// Apple Proximity Pairing, in steps of 10 percent. Layout from open source observation, not Apple documentation.
    public static func appleProximity(_ payload: Data) -> EarbudBattery? {
        let b = Array(payload)
        guard b.count >= 6, b[0] == 0x01 else { return nil }
        func level(_ nibble: UInt8) -> Level? { nibble <= 10 ? Level(percent: Int(nibble) * 10) : nil }
        return EarbudBattery(buds: [level(b[4] >> 4), level(b[4] & 0x0F)], namesSides: false, caseLevel: level(b[5] & 0x0F), isInferred: true)
    }

    /// "Left 80%, right 90% (charging), case 60%", or "80% and 90%, case 60%".
    public var text: String {
        func one(_ level: Level) -> String { "\(level.percent)%\(level.isCharging ? " (charging)" : "")" }
        var parts: [String] = []
        if namesSides { parts = ["Left \(one(buds[0]))", "right \(one(buds[1]))"] } else if !buds.isEmpty { parts = [buds.map(one).joined(separator: " and ")] }
        if let caseLevel { parts.append("\(parts.isEmpty ? "Case" : "case") \(one(caseLevel))") }
        return parts.joined(separator: ", ")
    }
}
