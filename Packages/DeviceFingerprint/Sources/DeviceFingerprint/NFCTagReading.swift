import Foundation

/// Everything one NFC tag gave. Filled by the reader in the app, so this file needs no Core NFC.
public struct NFCTagReading: Hashable, Sendable {
    public enum NDEF: Hashable, Sendable {
        case notSupported
        case readOnly(capacity: Int)
        case writable(capacity: Int)
    }

    /// The type iOS reports.
    public var type: String
    public var id: Data
    /// "ID", or "IDm" for FeliCa.
    public var idLabel: String
    /// Only ISO 15693 tags give the maker on their own.
    public var makerCode: Int?
    /// The reply to GET_VERSION.
    public var version: Data?
    /// Nil when the question failed.
    public var ndef: NDEF?
    public var records: [NFCRecord]
    /// Further values, as iOS gave them.
    public var more: [NFCRecord.Line]

    public init(type: String, id: Data, idLabel: String = "ID", makerCode: Int? = nil, version: Data? = nil, ndef: NDEF? = nil,
                records: [NFCRecord] = [], more: [NFCRecord.Line] = []) {
        self.type = type
        self.id = id
        self.idLabel = idLabel
        self.makerCode = makerCode
        self.version = version
        self.ndef = ndef
        self.records = records
        self.more = more
    }

    /// The exact chip when it names itself, or else the type.
    public var typeText: String { version.flatMap { Self.chips[Data($0)] } ?? type }

    public var idText: String { NFCBytes.hex(id, ":") }

    /// The first value on the tag that says what it is for, or else the type.
    public var title: String { records.lazy.compactMap { $0.lines.first?.value }.first { !$0.isEmpty } ?? typeText }

    public var kind: NFCRecord.Kind? { records.first { !$0.lines.isEmpty }?.kind }

    /// "Wi-Fi network · NTAG215", or the ID when nothing is stored.
    public var subtitle: String {
        records.lazy.compactMap { $0.lines.first }.first { !$0.value.isEmpty }.map { "\($0.label) · \(typeText)" } ?? idText
    }

    public var addresses: [String] { records.flatMap(\.addresses) }

    public var lines: [NFCRecord.Line] {
        var lines = [NFCRecord.Line("Type", typeText)]
        if typeText != type { lines.append(.init("Family", type)) }
        lines.append(.init(idLabel, id.isEmpty ? "None" : idText))
        if let note = idNote { lines.append(.init("ID kind", note)) }
        if let maker { lines.append(.init("Chip maker", maker)) }
        switch ndef {
        case .notSupported: lines.append(.init("NDEF", "Not supported"))
        case let .readOnly(capacity): lines += [.init("Writable", "No, read only"), .init("NDEF capacity", "\(capacity) bytes")]
        case let .writable(capacity): lines += [.init("Writable", "Yes"), .init("NDEF capacity", "\(capacity) bytes")]
        case nil: break
        }
        if let version { lines.append(.init("Version bytes", NFCBytes.hex(version, " "))) }
        return lines + more
    }

    /// Four byte IDs only, by NXP AN10927.
    private var idNote: String? {
        guard idLabel == "ID", id.count == 4, let first = id.first else { return nil }
        if first == 0x08 { return "Random, changes each time" }
        return first & 0x0F == 0x0F ? "Fixed, not unique" : nil
    }

    private var maker: String? {
        // A FeliCa IDm and a four byte ID carry no maker.
        guard let code = makerCode ?? (idLabel == "ID" && (id.count == 7 || id.count == 10) ? id.first.map(Int.init) : nil) else { return nil }
        return Self.makers[code] ?? String(format: "0x%02X", code)
    }

    /// The codes of ISO/IEC 7816-6.
    private static let makers: [Int: String] = [
        0x01: "Motorola", 0x02: "STMicroelectronics", 0x03: "Hitachi", 0x04: "NXP", 0x05: "Infineon", 0x06: "Cylink", 0x07: "Texas Instruments", 0x08: "Fujitsu",
        0x09: "Matsushita", 0x0A: "NEC", 0x0B: "Oki", 0x0C: "Toshiba", 0x0D: "Mitsubishi", 0x0E: "Samsung", 0x0F: "Hynix", 0x10: "LG"
    ]

    /// Full replies to GET_VERSION, from the NXP NTAG213/215/216 data sheet.
    private static let chips: [Data: String] = [
        Data([0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03]): "NTAG213",
        Data([0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x11, 0x03]): "NTAG215",
        Data([0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x13, 0x03]): "NTAG216"
    ]
}
