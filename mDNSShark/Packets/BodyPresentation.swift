// mDNSShark/Packets/BodyPresentation.swift
import Foundation
import HTTPExchange

/// What the detail screen shows for one message body, and what it says about the parts that are missing.
struct BodyPresentation: Equatable, Sendable {
    enum Content: Equatable, Sendable { case none, text(String), hex(String) }

    static let hexLimit = 4096

    var content = Content.none
    var notes: [String] = []
    /// True for a response body that was not kept, which the Response bodies setting decides.
    var isResponseNotRecorded = false

    static func make(message: HTTPMessageRecord, fellBehind: Bool = false) -> BodyPresentation {
        var shown = BodyPresentation()
        let isResponse = message.status != nil
        let stored = message.body ?? Data()
        let isCut = message.bodyTruncated || !message.complete

        if message.bodyLength == 0, stored.isEmpty {
            shown.notes.append(message.complete ? "No body." : "No body received.")
        } else if message.body == nil {
            shown.notes.append("Body not recorded (\(size(message.bodyLength))).")
            shown.isResponseNotRecorded = isResponse
        } else if message.bodyTruncated {
            shown.notes.append("First \(size(stored.count)) of \(size(message.bodyLength)) recorded.")
        }
        if fellBehind {
            shown.notes.append("Recording stopped: the capture fell behind.")
        } else if !message.complete, message.bodyLength > 0 {
            shown.notes.append("Connection closed before the body finished.")
        }
        guard !stored.isEmpty else { return shown }

        let encodings = BodyDecoder.encodings(message.headerValue("Content-Encoding"))
        var readable = stored
        if !encodings.isEmpty {
            let name = encodings.joined(separator: ", ")
            if let decoded = BodyDecoder.decode(stored, encoding: name, isCut: isCut) {
                readable = decoded
                shown.notes.append("Decoded from \(name).")
                if decoded.count >= BodyDecoder.outputLimit { shown.notes.append("Only the first \(size(decoded.count)) are decoded.") }
            } else {
                shown.notes.append("Could not be decoded from \(name).")
            }
        }
        if let text = text(readable, isCut: isCut || readable.count >= BodyDecoder.outputLimit) {
            shown.content = .text(text)
        } else {
            shown.content = .hex(HexDump.format([UInt8](readable.prefix(hexLimit))))
            if readable.count > hexLimit { shown.notes.append("Not text. First \(size(hexLimit)) of \(size(readable.count)) shown as hex.") }
        }
        return shown
    }

    /// Nil for anything but UTF-8 text. A cut body may end inside a character, so up to three last bytes are dropped.
    static func text(_ data: Data, isCut: Bool) -> String? {
        for dropped in 0...(isCut ? 3 : 0) {
            guard let text = String(bytes: data.dropLast(dropped), encoding: .utf8) else { continue }
            let isBinary = text.unicodeScalars.contains { $0.value < 32 && !"\t\n\r\u{0C}".unicodeScalars.contains($0) }
            return isBinary ? nil : text
        }
        return nil
    }

    static func size(_ bytes: Int) -> String { Int64(bytes).formatted(.byteCount(style: .file, spellsOutZero: false)) }

    /// Pieces of a long text, because one `Text` with a whole body takes seconds to lay out. Splits after a line break where there is one.
    static func pieces(of text: String, length: Int = 2000) -> [String] {
        var pieces: [String] = []
        var rest = Substring(text)
        while !rest.isEmpty {
            var end = rest.index(rest.startIndex, offsetBy: length, limitedBy: rest.endIndex) ?? rest.endIndex
            var next = end
            if end < rest.endIndex, let line = rest[..<end].lastIndex(where: \.isNewline) {
                // The break itself is drawn by the gap between two pieces.
                end = line
                next = rest.index(after: line)
            }
            pieces.append(String(rest[..<end]))
            rest = rest[next...]
        }
        return pieces
    }
}
