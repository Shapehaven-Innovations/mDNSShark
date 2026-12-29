// mDNSShark/Requests/ResponseBody.swift
import Foundation

/// A response body ready to show. Built off the main thread, because it can be a megabyte of text.
struct ResponseBody: Equatable, Sendable {
    /// What is missing or was changed.
    var notes: [String] = []
    /// The exact text, nil for a body that is not text.
    var text: String?
    /// `text` in pieces, because one very long `Text` takes seconds to lay out.
    var pieces: [String] = []
    /// The same text with JSON line breaks added, nil when it is not JSON.
    var formattedPieces: [String]?
    var hex: String?

    static let formatLimit = 256 << 10

    init(_ record: ResponseRecord) {
        let stored = record.body ?? Data()
        guard !stored.isEmpty else {
            if record.bodyLength == 0 {
                notes = ["No body."]
            } else {
                notes = ["The body was not read" + (record.bodyLength.map { " (\(BodyPresentation.size($0)))." } ?? ". Its size is unknown.")]
            }
            return
        }
        if record.bodyTruncated {
            let total = record.bodyLength.map { " of \(BodyPresentation.size($0))" } ?? ""
            notes.append("First \(BodyPresentation.size(stored.count))\(total) kept. The rest was discarded.")
        }
        if let encoding = record.headers.first(where: { $0.name.lowercased() == "content-encoding" })?.value {
            notes.append("Decoded from \(encoding) by iOS.")
        }
        if let text = BodyPresentation.text(stored, isCut: record.bodyTruncated) {
            self.text = text
            pieces = BodyPresentation.pieces(of: text)
            if !record.bodyTruncated, stored.count <= Self.formatLimit {
                formattedPieces = JSONLayout.indented(stored).map { BodyPresentation.pieces(of: $0) }
            }
        } else {
            hex = HexDump.format([UInt8](stored.prefix(BodyPresentation.hexLimit)))
            if stored.count > BodyPresentation.hexLimit {
                notes.append("Not text. First \(BodyPresentation.size(BodyPresentation.hexLimit)) of \(BodyPresentation.size(stored.count)) shown as hex.")
            }
        }
    }
}

/// Adds line breaks and indents to JSON. Keys keep their order and numbers their digits, which decoding and encoding would change.
enum JSONLayout {
    /// Deep nesting can make the indents many times larger than the data.
    static let outputLimit = 2 << 20

    /// Nil when the data is not JSON, or its layout would pass `outputLimit`.
    static func indented(_ data: Data) -> String? {
        guard (try? JSONSerialization.jsonObject(with: data)) != nil else { return nil }
        let bytes = [UInt8](data)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count * 2)
        var depth = 0, inString = false, isEscaped = false
        func newLine() {
            out.append(0x0A)
            out.append(contentsOf: repeatElement(0x20, count: depth * 2))
        }
        for (index, byte) in bytes.enumerated() {
            if out.count > outputLimit { return nil }
            if inString {
                out.append(byte)
                if isEscaped { isEscaped = false } else if byte == UInt8(ascii: "\\") { isEscaped = true } else if byte == UInt8(ascii: "\"") { inString = false }
                continue
            }
            switch byte {
            case 0x20, 0x09, 0x0A, 0x0D: continue
            case UInt8(ascii: "\""):
                inString = true
                out.append(byte)
            case UInt8(ascii: "{"), UInt8(ascii: "["):
                out.append(byte)
                depth += 1
                // An empty object or array stays on one line.
                let next = bytes[(index + 1)...].first { ![0x20, 0x09, 0x0A, 0x0D].contains($0) }
                if next != UInt8(ascii: "}"), next != UInt8(ascii: "]") { newLine() }
            case UInt8(ascii: "}"), UInt8(ascii: "]"):
                depth -= 1
                if let last = out.last, last != UInt8(ascii: "{"), last != UInt8(ascii: "[") { newLine() }
                out.append(byte)
            case UInt8(ascii: ","):
                out.append(byte)
                newLine()
            case UInt8(ascii: ":"):
                out.append(contentsOf: [byte, 0x20])
            default: out.append(byte)
            }
        }
        return String(bytes: out, encoding: .utf8)
    }
}
