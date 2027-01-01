import Foundation

/// Values a Bluetooth device broadcasts about itself, readable without connecting.
public struct BLESensorReading: Equatable, Sendable {
    public struct Value: Equatable, Sendable {
        public var label: String
        public var text: String

        public init(_ label: String, _ text: String) {
            self.label = label
            self.text = text
        }
    }

    /// The published format the values were read with, shown as their source.
    public var format: String
    /// The product the format names, when it names one.
    public var product: String?
    public var values: [Value] = []
    /// The device's own hardware address as the frame carries it. Kept in memory for matching, never written to disk.
    public var hardwareAddress: String?
    /// True when the frame says its values are encrypted, so none can be shown.
    public var isEncrypted = false

    public init(format: String, product: String? = nil, values: [Value] = [], hardwareAddress: String? = nil, isEncrypted: Bool = false) {
        self.format = format
        self.product = product
        self.values = values
        self.hardwareAddress = hardwareAddress
        self.isEncrypted = isEncrypted
    }
}

extension BLESensorReading {
    /// Some devices send one value per frame, so values the new frame lacks are kept, in their old order. A button press is over by then.
    public func merged(over old: BLESensorReading?) -> BLESensorReading {
        guard let old else { return self }
        // Two known addresses that differ are two sensors.
        if let mine = hardwareAddress, let other = old.hardwareAddress, mine != other { return self }
        // Shelly sends its model and address beside or between BTHome frames; they do not replace the readings.
        if format == "Shelly", old.format == "BTHome", !old.values.isEmpty || old.isEncrypted {
            var kept = old
            kept.hardwareAddress = hardwareAddress ?? old.hardwareAddress
            return kept
        }
        guard old.format == format, !isEncrypted else { return self }
        var merged = self, rest = values
        merged.values = []
        for value in old.values {
            let new = rest.filter { $0.label == value.label }
            if !new.isEmpty {
                merged.values += new
                rest.removeAll { $0.label == value.label }
            } else if value.label != "Button", !values.contains(where: { $0.label == value.label }) {
                merged.values.append(value)
            }
        }
        merged.values += rest
        // An idle frame has no values and says nothing about encryption.
        merged.isEncrypted = values.isEmpty && old.isEncrypted
        merged.product = product ?? old.product
        merged.hardwareAddress = hardwareAddress ?? old.hardwareAddress
        return merged
    }

    /// The first two readings for one line of text; a state such as "Clear" needs its label.
    public var summary: [String] {
        values.filter { !$0.label.hasPrefix("Battery") && $0.label != "Model ID" }.prefix(2)
            .map { $0.text.contains(where: \.isNumber) ? $0.text : "\($0.label): \($0.text)" }
    }
}

/// Decoders for documented sensor broadcasts. Each returns nil when the bytes do not fit its format.
public enum BLESensorDecoder {
    /// `serviceData` is keyed by the short upper case UUID. The first format that fits wins.
    public static func reading(serviceData: [String: Data], companyID: UInt16?, manufacturerPayload: Data?, localName: String?) -> BLESensorReading? {
        let payload = Array(manufacturerPayload ?? Data())
        if let data = serviceData["FCD2"], var reading = btHome(Array(data)) {
            if companyID == 0x0BA9 { reading.hardwareAddress = shelly(payload)?.hardwareAddress }
            return reading
        }
        if let data = serviceData["FD3D"], let reading = switchBot(Array(data), manufacturer: companyID == 0x0969 ? payload : []) { return reading }
        if let data = serviceData["FE95"], let reading = xiaomi(Array(data)) { return reading }
        if companyID == 0x0499, let reading = ruuvi(payload) { return reading }
        if companyID == 0x0BA9, let reading = shelly(payload) { return reading }
        if let companyID, let reading = govee(payload, companyID: companyID, name: localName ?? "") { return reading }
        return nil
    }

    // MARK: BTHome v2 (https://bthome.io/format/)

    private struct BTHomeObject {
        var label: String
        var size: Int
        var signed = false
        var factor = 1.0
        var digits = 0
        var unit = ""
    }

    private static let btHomeNumbers: [UInt8: BTHomeObject] = [
        0x01: .init(label: "Battery", size: 1, unit: "%"),
        0x02: .init(label: "Temperature", size: 2, signed: true, factor: 0.01, digits: 2, unit: " °C"),
        0x45: .init(label: "Temperature", size: 2, signed: true, factor: 0.1, digits: 1, unit: " °C"),
        0x57: .init(label: "Temperature", size: 1, signed: true, unit: " °C"),
        0x58: .init(label: "Temperature", size: 1, signed: true, factor: 0.35, digits: 1, unit: " °C"),
        0x03: .init(label: "Humidity", size: 2, factor: 0.01, digits: 2, unit: "%"),
        0x2E: .init(label: "Humidity", size: 1, unit: "%"),
        0x04: .init(label: "Pressure", size: 3, factor: 0.01, digits: 2, unit: " hPa"),
        0x05: .init(label: "Illuminance", size: 3, factor: 0.01, digits: 2, unit: " lx"),
        0x08: .init(label: "Dew point", size: 2, signed: true, factor: 0.01, digits: 2, unit: " °C"),
        0x0A: .init(label: "Energy", size: 3, factor: 0.001, digits: 3, unit: " kWh"),
        0x0B: .init(label: "Power", size: 3, factor: 0.01, digits: 2, unit: " W"),
        0x0C: .init(label: "Voltage", size: 2, factor: 0.001, digits: 3, unit: " V"),
        0x4A: .init(label: "Voltage", size: 2, factor: 0.1, digits: 1, unit: " V"),
        0x0D: .init(label: "PM2.5", size: 2, unit: " µg/m³"),
        0x0E: .init(label: "PM10", size: 2, unit: " µg/m³"),
        0x12: .init(label: "CO2", size: 2, unit: " ppm"),
        0x13: .init(label: "TVOC", size: 2, unit: " µg/m³"),
        0x14: .init(label: "Moisture", size: 2, factor: 0.01, digits: 2, unit: "%"),
        0x2F: .init(label: "Moisture", size: 1, unit: "%"),
        0x3F: .init(label: "Rotation", size: 2, signed: true, factor: 0.1, digits: 1, unit: "°"),
        0x40: .init(label: "Distance", size: 2, unit: " mm"),
        0x41: .init(label: "Distance", size: 2, factor: 0.1, digits: 1, unit: " m"),
        0x43: .init(label: "Current", size: 2, factor: 0.001, digits: 3, unit: " A"),
        0x46: .init(label: "UV index", size: 1, factor: 0.1, digits: 1),
        0x4D: .init(label: "Energy", size: 4, factor: 0.001, digits: 3, unit: " kWh")
    ]

    /// One byte, 0 or 1, with the words for each.
    private static let btHomeStates: [UInt8: (label: String, off: String, on: String)] = [
        0x0F: ("State", "Off", "On"), 0x10: ("Power", "Off", "On"), 0x11: ("Opening", "Closed", "Open"),
        0x15: ("Battery state", "Normal", "Low"), 0x16: ("Charging", "No", "Yes"), 0x17: ("Carbon monoxide", "Clear", "Detected"),
        0x18: ("Cold", "Normal", "Cold"), 0x19: ("Connectivity", "Disconnected", "Connected"), 0x1A: ("Door", "Closed", "Open"),
        0x1B: ("Garage door", "Closed", "Open"), 0x1C: ("Gas", "Clear", "Detected"), 0x1D: ("Heat", "Normal", "Hot"),
        0x1E: ("Light", "Dark", "Light"), 0x1F: ("Lock", "Locked", "Unlocked"), 0x20: ("Moisture", "Dry", "Wet"),
        0x21: ("Motion", "Clear", "Detected"), 0x22: ("Moving", "No", "Yes"), 0x23: ("Occupancy", "Clear", "Detected"),
        0x24: ("Plug", "Unplugged", "Plugged in"), 0x25: ("Presence", "Away", "Home"), 0x26: ("Problem", "None", "Problem"),
        0x27: ("Running", "No", "Yes"), 0x28: ("Safety", "Unsafe", "Safe"), 0x29: ("Smoke", "Clear", "Detected"),
        0x2A: ("Sound", "Clear", "Detected"), 0x2B: ("Tamper", "Off", "On"), 0x2C: ("Vibration", "Clear", "Detected"),
        0x2D: ("Window", "Closed", "Open")
    ]

    private static let btHomeButton: [UInt8: String] = [
        0x01: "Press", 0x02: "Double press", 0x03: "Triple press", 0x04: "Long press", 0x05: "Long double press",
        0x06: "Long triple press", 0x80: "Hold", 0x81: "Hold released"
    ]

    /// Sizes of objects that are stepped over without being shown.
    private static let btHomeSkipped: [UInt8: Int] = [
        0x00: 1, 0x06: 2, 0x07: 2, 0x09: 1, 0x3C: 2, 0x3D: 2, 0x3E: 4, 0x42: 3, 0x44: 2, 0x47: 2, 0x48: 2, 0x49: 2, 0x4B: 3, 0x4C: 4,
        0x4E: 4, 0x4F: 4, 0x50: 4, 0x51: 2, 0x52: 2, 0x55: 4, 0x56: 2, 0x59: 1, 0x5A: 2, 0x5B: 4, 0x5C: 4, 0x5D: 2, 0x5E: 2, 0x5F: 2,
        0x60: 1, 0x61: 2, 0x62: 4, 0x63: 4, 0x64: 1, 0x65: 1, 0x66: 2, 0x67: 1, 0xF0: 2, 0xF1: 4, 0xF2: 3
    ]

    static func btHome(_ b: [UInt8]) -> BLESensorReading? {
        guard let info = b.first, info >> 5 == 2 else { return nil }
        var reading = BLESensorReading(format: "BTHome", isEncrypted: info & 0x01 != 0)
        guard !reading.isEncrypted else { return reading }
        var i = 1
        // An unknown object ends the walk, because its length is not known.
        while i < b.count {
            let id = b[i]
            i += 1
            if id == 0x53 || id == 0x54 {
                guard i < b.count else { break }
                i += 1 + Int(b[i])
            } else if let object = btHomeNumbers[id] {
                guard i + object.size <= b.count else { break }
                let raw = integer(b[i..<(i + object.size)], signed: object.signed)
                reading.values.append(.init(object.label, number(Double(raw) * object.factor, digits: object.digits) + object.unit))
                i += object.size
            } else if let state = btHomeStates[id] {
                guard i < b.count else { break }
                reading.values.append(.init(state.label, b[i] == 0 ? state.off : state.on))
                i += 1
            } else if id == 0x3A {
                guard i < b.count else { break }
                if let press = btHomeButton[b[i]] { reading.values.append(.init("Button", press)) }
                i += 1
            } else if let size = btHomeSkipped[id] {
                i += size
            } else {
                break
            }
        }
        return reading
    }

    /// The IDs of the objects in a frame, "02,03", so frames that alternate can be told apart. Nil for other data.
    static func btHomeShape(_ b: [UInt8]) -> String? {
        guard let info = b.first, info >> 5 == 2 else { return nil }
        guard info & 0x01 == 0 else { return "encrypted" }
        var ids: [UInt8] = []
        var i = 1
        while i < b.count {
            let id = b[i]
            ids.append(id)
            i += 1
            if id == 0x53 || id == 0x54 {
                guard i < b.count else { break }
                i += 1 + Int(b[i])
            } else if let size = btHomeNumbers[id]?.size ?? btHomeSkipped[id] ?? (btHomeStates[id] != nil || id == 0x3A ? 1 : nil) {
                i += size
            } else {
                break
            }
        }
        return ids.map { String(format: "%02X", $0) }.joined(separator: ",")
    }

    // MARK: SwitchBot (https://github.com/OpenWonderLabs/SwitchBotAPI-BLE)

    /// Lower and upper case letters are the normal and the pairing form of one product.
    private static let switchBotProducts: [UInt8: String] = [
        0x48: "Bot", 0x54: "Meter", 0x74: "Meter", 0x69: "Meter Plus", 0x49: "Meter Plus", 0x34: "Meter Pro", 0x35: "Meter Pro CO2",
        0x77: "Outdoor Meter", 0x57: "Outdoor Meter", 0x65: "Humidifier", 0x45: "Humidifier", 0x63: "Curtain", 0x43: "Curtain",
        0x7B: "Curtain 3", 0x5B: "Curtain 3", 0x73: "Motion Sensor", 0x53: "Motion Sensor", 0x64: "Contact Sensor", 0x44: "Contact Sensor",
        0x75: "Color Bulb", 0x55: "Color Bulb", 0x72: "LED Strip Light", 0x52: "LED Strip Light", 0x71: "Ceiling Light", 0x51: "Ceiling Light",
        0x6E: "Ceiling Light Pro", 0x4E: "Ceiling Light Pro", 0x6F: "Lock", 0x4F: "Lock", 0x24: "Lock Pro", 0x2D: "Lock Lite",
        0x67: "Plug Mini", 0x47: "Plug Mini", 0x6A: "Plug Mini", 0x4A: "Plug Mini", 0x3F: "Plug Mini", 0x76: "Hub 2", 0x56: "Hub 2",
        0x25: "Hub Mini Matter", 0x23: "Evaporative Humidifier", 0x78: "Blind Tilt", 0x58: "Blind Tilt", 0x26: "Water Leak Detector",
        0x79: "Keypad", 0x59: "Keypad", 0x3C: "Relay Switch 1PM", 0x3B: "Relay Switch 1", 0x3D: "Relay Switch 2PM", 0x62: "Remote",
        0x42: "Remote", 0x27: "Universal Remote", 0x2C: "Roller Shade", 0x7E: "Circulator Fan", 0x5E: "Circulator Fan",
        0x3E: "Garage Door Opener", 0x7A: "Floor Cleaning Robot S10", 0x5A: "Floor Cleaning Robot S10", 0x7D: "Robot Vacuum K10+",
        0x5D: "Robot Vacuum K10+", 0x28: "Robot Vacuum K10+ Pro", 0x2A: "Air Purifier", 0x2B: "Air Purifier"
    ]
    private static let switchBotMeters: Set<UInt8> = [0x54, 0x74, 0x69, 0x49, 0x34, 0x35, 0x77, 0x57]
    /// Products documented to carry their battery level in byte 2.
    private static let switchBotBattery: Set<UInt8> = switchBotMeters.union([0x48, 0x63, 0x43, 0x64, 0x44, 0x73, 0x53])

    static func switchBot(_ b: [UInt8], manufacturer: [UInt8]) -> BLESensorReading? {
        guard let first = b.first, let product = switchBotProducts[first & 0x7F] else { return nil }
        let type = first & 0x7F
        var reading = BLESensorReading(format: "SwitchBot", product: "SwitchBot \(product)")
        if manufacturer.count >= 6 { reading.hardwareAddress = address(manufacturer[0..<6]) }
        // Newer meters send the climate bytes only in the manufacturer data.
        let climate: ArraySlice<UInt8>? = b.count >= 6 ? b[3..<6] : manufacturer.count >= 11 ? manufacturer[8..<11] : nil
        if switchBotMeters.contains(type), let climate = climate.map(Array.init) {
            let magnitude = Double(climate[1] & 0x7F) + Double(climate[0] & 0x0F) / 10
            reading.values.append(.init("Temperature", number(climate[1] & 0x80 != 0 ? magnitude : -magnitude, digits: 1) + " °C"))
            reading.values.append(.init("Humidity", "\(climate[2] & 0x7F)%"))
        }
        if type == 0x64 || type == 0x44, b.count >= 4 {
            let state = (b[3] >> 1) & 0x03
            if state < 3 { reading.values.append(.init("Door", ["Closed", "Open", "Left open"][Int(state)])) }
        }
        if switchBotBattery.contains(type), b.count >= 3, b[2] & 0x7F <= 100 { reading.values.append(.init("Battery", "\(b[2] & 0x7F)%")) }
        return reading
    }

    // MARK: Xiaomi MiBeacon (https://github.com/Bluetooth-Devices/xiaomi-ble)

    static func xiaomi(_ b: [UInt8]) -> BLESensorReading? {
        guard b.count >= 5 else { return nil }
        let control = UInt16(b[0]) | UInt16(b[1]) << 8
        guard control & 0x80 == 0, control >> 12 >= 2 else { return nil }
        var reading = BLESensorReading(format: "Xiaomi MiBeacon", isEncrypted: control & 0x08 != 0)
        var i = 5
        if control & 0x10 != 0 {
            guard b.count >= i + 6 else { return nil }
            reading.hardwareAddress = address(b[i..<(i + 6)].reversed())
            i += 6
        }
        if control & 0x20 != 0 {
            guard i < b.count else { return reading }
            i += b[i] & 0x20 != 0 ? 2 : 1
        }
        guard !reading.isEncrypted, control & 0x40 != 0 else { return reading }
        while i + 3 <= b.count {
            let type = UInt16(b[i]) | UInt16(b[i + 1]) << 8, end = i + 3 + Int(b[i + 2])
            guard end <= b.count else { break }
            let value = b[(i + 3)..<end]
            switch (type, value.count) {
            case (0x100A, 1): reading.values.append(.init("Battery", "\(value[value.startIndex])%"))
            case (0x1004, 2): reading.values.append(.init("Temperature", tenths(value, signed: true) + " °C"))
            case (0x1006, 2): reading.values.append(.init("Humidity", tenths(value, signed: false) + "%"))
            case (0x100D, 4):
                reading.values.append(.init("Temperature", tenths(value.prefix(2), signed: true) + " °C"))
                reading.values.append(.init("Humidity", tenths(value.suffix(2), signed: false) + "%"))
            default: break
            }
            i = end
        }
        return reading
    }

    /// Like `btHomeShape`, with the two byte object IDs of MiBeacon.
    static func xiaomiShape(_ b: [UInt8]) -> String? {
        guard b.count >= 5 else { return nil }
        let control = UInt16(b[0]) | UInt16(b[1]) << 8
        if control & 0x08 != 0 { return "encrypted" }
        var i = control & 0x10 != 0 ? 11 : 5
        if control & 0x20 != 0, i < b.count { i += b[i] & 0x20 != 0 ? 2 : 1 }
        guard control & 0x40 != 0 else { return nil }
        var ids: [String] = []
        while i + 3 <= b.count {
            ids.append(String(format: "%02X%02X", b[i + 1], b[i]))
            i += 3 + Int(b[i + 2])
        }
        return ids.isEmpty ? nil : ids.joined(separator: ",")
    }

    // MARK: Ruuvi data format 5 (https://docs.ruuvi.com/communication/bluetooth-advertisements/data-format-5-rawv2)

    static func ruuvi(_ b: [UInt8]) -> BLESensorReading? {
        guard b.count >= 24, b[0] == 5 else { return nil }
        func word(_ i: Int) -> UInt16 { UInt16(b[i]) << 8 | UInt16(b[i + 1]) }
        var reading = BLESensorReading(format: "Ruuvi", product: "RuuviTag")
        if word(1) != 0x8000 { reading.values.append(.init("Temperature", number(Double(Int16(bitPattern: word(1))) * 0.005, digits: 2) + " °C")) }
        if word(3) != 0xFFFF { reading.values.append(.init("Humidity", number(Double(word(3)) * 0.0025, digits: 2) + "%")) }
        if word(5) != 0xFFFF { reading.values.append(.init("Pressure", number((Double(word(5)) + 50_000) / 100, digits: 2) + " hPa")) }
        if word(13) >> 5 != 0x7FF { reading.values.append(.init("Battery voltage", number(Double(word(13) >> 5 + 1600) / 1000, digits: 3) + " V")) }
        reading.hardwareAddress = address(b[18..<24])
        return reading
    }

    // MARK: Shelly (https://github.com/home-assistant-libs/aioshelly, ble/manufacturer_data.py)

    static func shelly(_ b: [UInt8]) -> BLESensorReading? {
        let sizes: [UInt8: Int] = [0x01: 2, 0x0A: 6, 0x0B: 2]
        var reading = BLESensorReading(format: "Shelly")
        var i = 0
        while i < b.count, let size = sizes[b[i]], i + 1 + size <= b.count {
            let value = b[(i + 1)..<(i + 1 + size)]
            if b[i] == 0x0A { reading.hardwareAddress = address(value.reversed()) }
            if b[i] == 0x0B { reading.values.append(.init("Model ID", String(format: "0x%04X", integer(value, signed: false)))) }
            i += 1 + size
        }
        return i == 0 ? nil : reading
    }

    // MARK: Govee (https://github.com/Bluetooth-Devices/govee-ble)

    static func govee(_ payload: [UInt8], companyID: UInt16, name: String) -> BLESensorReading? {
        var b = payload
        // Some models append an iBeacon-like trailer with this text.
        if b.count > 25, Data(b).range(of: Data("INTELLI_ROCKS".utf8)) != nil { b.removeLast(25) }
        let start: Int, packed: Bool
        switch (companyID, b.count) {
        case (0xEC88, 6): (start, packed) = (1, true)
        case (0xEC88, 7), (0xEC88, 9): (start, packed) = (1, false)
        case (0x8801, 9): (start, packed) = (4, false)
        default: return nil
        }
        let model = ["H5072", "H5074", "H5075", "H5051", "H5052", "H5071", "H5179"].first(where: name.contains)
        var reading = BLESensorReading(format: "Govee", product: model.map { "Govee \($0)" } ?? "Govee thermometer")
        let temperature: Double, humidity: Double, battery: UInt8
        if packed {
            let raw = Int(b[start]) << 16 | Int(b[start + 1]) << 8 | Int(b[start + 2]), magnitude = raw & 0x7FFFFF
            temperature = Double(magnitude / 1000) / (raw & 0x800000 != 0 ? -10 : 10)
            humidity = Double(magnitude % 1000) / 10
            battery = b[start + 3]
        } else {
            temperature = Double(integer(b[start..<(start + 2)], signed: true)) / 100
            humidity = Double(integer(b[(start + 2)..<(start + 4)], signed: false)) / 100
            battery = b[start + 4]
        }
        let faulty = packed && battery & 0x80 != 0
        if !faulty, (-40...100).contains(temperature), humidity <= 100 {
            reading.values.append(.init("Temperature", number(temperature, digits: packed ? 1 : 2) + " °C"))
            reading.values.append(.init("Humidity", number(humidity, digits: packed ? 1 : 2) + "%"))
        }
        let level = packed ? battery & 0x7F : battery
        if level <= 100 { reading.values.append(.init("Battery", "\(level)%")) }
        return reading
    }

    // MARK: Helpers

    /// Little endian, up to 4 bytes.
    private static func integer(_ bytes: ArraySlice<UInt8>, signed: Bool) -> Int {
        let raw = bytes.reversed().reduce(0) { $0 << 8 | Int($1) }
        let bits = bytes.count * 8
        return signed && raw >> (bits - 1) == 1 ? raw - (1 << bits) : raw
    }

    private static func tenths(_ bytes: ArraySlice<UInt8>, signed: Bool) -> String { number(Double(integer(bytes, signed: signed)) / 10, digits: 1) }

    /// A small negative value rounds to "-0.0", which is shown as zero.
    private static func number(_ value: Double, digits: Int) -> String {
        let text = String(format: "%.\(digits)f", value)
        return text.hasPrefix("-") && Double(text) == 0 ? String(text.dropFirst()) : text
    }

    /// Nil for all zeros or all ones, which devices send when they have no address to give.
    static func address(_ bytes: some Sequence<UInt8>) -> String? {
        let seen = Set(bytes)
        guard seen != [0x00], seen != [0xFF] else { return nil }
        return bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
    }
}
