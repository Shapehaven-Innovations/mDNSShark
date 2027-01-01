import Foundation

/// One NDEF record as it was on the tag, and what its published layout says it holds.
public struct NFCRecord: Hashable, Sendable {
    public enum Kind: Sendable { case empty, uri, text, wifi, bluetooth, other }

    public struct Line: Hashable, Sendable {
        public var label: String
        public var value: String
        public init(_ label: String, _ value: String) {
            self.label = label
            self.value = value
        }
    }

    /// The type name format, 0 to 7.
    public var format: UInt8
    public var type: Data
    public var id: Data
    public var payload: Data

    public init(format: UInt8, type: Data, id: Data = Data(), payload: Data) {
        // Copied, so that indexes start at 0 whatever the caller cut them from.
        self.format = format
        self.type = Data(type)
        self.id = Data(id)
        self.payload = Data(payload)
    }

    public var kind: Kind {
        switch (format, typeName) {
        case (0, _): return .empty
        case (1, "U"), (3, _): return .uri
        case (1, "T"): return .text
        case (2, "application/vnd.wfa.wsc"): return .wifi
        case (2, "application/vnd.bluetooth.ep.oob"), (2, "application/vnd.bluetooth.le.oob"): return .bluetooth
        default: return .other
        }
    }

    /// The main value first. Empty when the bytes do not follow the layout of their type.
    public var lines: [Line] { decoded.lines }

    /// The addresses in Bluetooth and Wi-Fi records, as "00:00:5E:00:53:30".
    public var addresses: [String] { decoded.addresses }

    /// "urn:nfc:wkt:U", "text/vcard" or "urn:nfc:ext:android.com:pkg".
    public var typeText: String {
        switch format {
        case 0: return "Empty"
        case 1: return "urn:nfc:wkt:\(typeName)"
        case 2: return typeName
        case 3: return "Absolute URI"
        case 4: return "urn:nfc:ext:\(typeName)"
        case 5: return "Unknown"
        case 6: return "Unchanged"
        default: return "Reserved"
        }
    }

    private var typeName: String { String(data: type, encoding: .utf8) ?? NFCBytes.hex(type, " ") }

    private var decoded: (lines: [Line], addresses: [String]) {
        switch kind {
        case .empty: return ([], [])
        case .uri: return (uri.map { [Line(Self.uriLabel($0), $0)] } ?? [], [])
        case .text: return (text, [])
        case .wifi: return wifi
        case .bluetooth: return bluetooth
        case .other: return (plainText.map { [Line("Text", $0)] } ?? [], [])
        }
    }

    // MARK: Address and text

    private static func uriLabel(_ uri: String) -> String {
        if uri.hasPrefix("MT:") { return "Matter setup code" }
        if uri.hasPrefix("X-HM:") { return "HomeKit setup code" }
        return uri.hasPrefix("http://") || uri.hasPrefix("https://") ? "Web address" : "URI"
    }

    private var uri: String? {
        if format == 3 { return String(data: type, encoding: .utf8) }
        guard let code = payload.first, let rest = String(data: payload.dropFirst(), encoding: .utf8) else { return nil }
        // The standard reads an unknown code as no prefix; the bytes show the code.
        return (Int(code) < Self.prefixes.count ? Self.prefixes[Int(code)] : "") + rest
    }

    private static let prefixes = [
        "", "http://www.", "https://www.", "http://", "https://", "tel:", "mailto:", "ftp://anonymous:anonymous@", "ftp://ftp.", "ftps://", "sftp://", "smb://",
        "nfs://", "ftp://", "dav://", "news:", "telnet://", "imap:", "rtsp://", "urn:", "pop:", "sip:", "sips:", "tftp:", "btspp://", "btl2cap://", "btgoep://",
        "tcpobex://", "irdaobex://", "file://", "urn:epc:id:", "urn:epc:tag:", "urn:epc:pat:", "urn:epc:raw:", "urn:epc:", "urn:nfc:"
    ]

    private var text: [Line] {
        guard let status = payload.first else { return [] }
        let length = Int(status & 0x3F)
        guard payload.count > length, let language = String(data: payload[1..<1 + length], encoding: .utf8) else { return [] }
        let bytes = Data(payload[(1 + length)...])
        // UTF-16 without a byte order mark is big endian.
        let hasMark = bytes.starts(with: [0xFE, 0xFF]) || bytes.starts(with: [0xFF, 0xFE])
        guard let text = String(data: bytes, encoding: status & 0x80 == 0 ? .utf8 : hasMark ? .utf16 : .utf16BigEndian) else { return [] }
        return [Line("Text", text)] + (language.isEmpty ? [] : [Line("Language", language)])
    }

    /// Bytes of an unknown type, only when they are readable.
    private var plainText: String? {
        guard let text = String(data: payload, encoding: .utf8), !text.isEmpty,
              !text.unicodeScalars.contains(where: { $0.properties.generalCategory == .control && !"\r\n\t".unicodeScalars.contains($0) }) else { return nil }
        return text
    }

    // MARK: Wi-Fi

    private var wifi: (lines: [Line], addresses: [String]) {
        var lines: [Line] = [], addresses: [String] = []
        for credential in NFCBytes.fields(payload, wide: true) where credential.type == 0x100E {
            let fields = NFCBytes.fields(credential.value, wide: true)
            func first(_ type: Int) -> Data? { fields.first { $0.type == type }?.value }
            if let name = first(0x1045) { lines.append(Line("Wi-Fi network", NFCBytes.text(name))) }
            if let password = first(0x1027), !password.isEmpty { lines.append(Line("Password", NFCBytes.text(password))) }
            if let value = first(0x1003) { lines.append(Line("Authentication", Self.flags(value, Self.authentication))) }
            if let value = first(0x100F) { lines.append(Line("Encryption", Self.flags(value, Self.encryption))) }
            if let value = first(0x1020), value.count == 6 {
                let address = NFCBytes.hex(value, ":")
                lines.append(Line("MAC address", address))
                addresses.append(address)
            }
        }
        return (lines, addresses)
    }

    private static let authentication: [(UInt16, String)] = [(0x01, "Open"), (0x02, "WPA Personal"), (0x04, "Shared key"), (0x08, "WPA Enterprise"),
                                                             (0x10, "WPA2 Enterprise"), (0x20, "WPA2 Personal"), (0x40, "WPA3 Personal")]
    private static let encryption: [(UInt16, String)] = [(0x01, "None"), (0x02, "WEP"), (0x04, "TKIP"), (0x08, "AES")]

    /// The names of the set bits, or the bytes when a bit has no name here.
    private static func flags(_ data: Data, _ names: [(UInt16, String)]) -> String {
        guard data.count == 2 else { return NFCBytes.hex(data, " ") }
        let value = data.reduce(UInt16(0)) { $0 << 8 | UInt16($1) }
        let known = names.filter { value & $0.0 != 0 }
        guard value != 0, known.reduce(UInt16(0), { $0 | $1.0 }) == value else { return String(format: "0x%04X", value) }
        return known.map(\.1).joined(separator: ", ")
    }

    // MARK: Bluetooth

    private var bluetooth: (lines: [Line], addresses: [String]) {
        var address: String?, lowEnergy: (address: String, isPublic: Bool)?
        var fields = payload
        if typeName.hasSuffix(".ep.oob") {
            // Two bytes of length, then the address, last byte first.
            guard payload.count >= 8 else { return ([], []) }
            address = NFCBytes.hex(Data(payload[2..<8].reversed()), ":")
            fields = Data(payload[8...])
        }
        var name: String?
        for field in NFCBytes.fields(fields, wide: false) {
            switch field.type {
            case 0x08, 0x09: name = NFCBytes.text(field.value)
            case 0x1B where field.value.count == 7:
                lowEnergy = (NFCBytes.hex(Data(field.value.prefix(6).reversed()), ":"), field.value.last.map { $0 & 1 == 0 } ?? false)
            default: break
            }
        }
        let lines = [name.map { Line("Bluetooth device", $0) }, address.map { Line("Bluetooth address", $0) },
                     lowEnergy.map { Line("Bluetooth LE address", $0.address) }, lowEnergy.map { Line("LE address type", $0.isPublic ? "Public" : "Random") }]
        // A random address is no maker's and cannot be matched.
        return (lines.compactMap { $0 }, [address, lowEnergy.flatMap { $0.isPublic ? $0.address : nil }].compactMap { $0 })
    }
}

enum NFCBytes {
    static func hex(_ data: Data, _ separator: String) -> String {
        data.map { String(format: "%02X", $0) }.joined(separator: separator)
    }

    static func text(_ data: Data) -> String { String(data: data, encoding: .utf8) ?? hex(data, " ") }

    /// Wide: two bytes of type and two of length (Wi-Fi). Otherwise one byte of length, which counts the type byte after it (Bluetooth).
    /// Stops at a length beyond the data.
    static func fields(_ data: Data, wide: Bool) -> [(type: Int, value: Data)] {
        let bytes = [UInt8](data)
        var found: [(type: Int, value: Data)] = [], i = 0
        while i + (wide ? 4 : 2) <= bytes.count {
            let length = wide ? Int(bytes[i + 2]) << 8 | Int(bytes[i + 3]) : Int(bytes[i]) - 1
            let type = wide ? Int(bytes[i]) << 8 | Int(bytes[i + 1]) : Int(bytes[i + 1])
            i += wide ? 4 : 2
            guard length >= 0, i + length <= bytes.count else { break }
            found.append((type, Data(bytes[i..<i + length])))
            i += length
        }
        return found
    }
}
