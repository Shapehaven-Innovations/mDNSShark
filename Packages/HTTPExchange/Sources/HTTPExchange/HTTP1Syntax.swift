import Foundation

/// Pure line scanners of RFC 9112, shared by the message parser and later request framing.
package enum HTTP1Syntax {
    package enum BodyFraming: Equatable { case none, length(Int), chunked, invalid }

    /// UTF-8 when the bytes survive the round trip, else Latin-1, so no byte is lost.
    package static func text(_ bytes: some Collection<UInt8>) -> String {
        exactUTF8(bytes) ?? String(String.UnicodeScalarView(bytes.map { Unicode.Scalar($0) }))
    }

    package static func exactUTF8(_ bytes: some Collection<UInt8>) -> String? {
        let text = String(decoding: bytes, as: UTF8.self)
        return text.utf8.elementsEqual(bytes) ? text : nil
    }

    /// For text cut at a byte limit, where the last character may be broken.
    package static func lossyUTF8(_ bytes: some Collection<UInt8>) -> String {
        String(decoding: bytes, as: UTF8.self)
    }

    package static func isTokenByte(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x30...0x39, 0x41...0x5A, 0x61...0x7A: return true
        case 0x21, 0x23...0x27, 0x2A, 0x2B, 0x2D, 0x2E, 0x5E...0x60, 0x7C, 0x7E: return true
        default: return false
        }
    }

    /// `METHOD SP target SP HTTP/1.x`, without the line ending.
    package static func requestLine(_ line: [UInt8]) -> StartLine? {
        let parts = line.split(separator: 0x20, omittingEmptySubsequences: false)
        guard parts.count == 3, !parts[0].isEmpty, parts[0].allSatisfy(isTokenByte), !parts[1].isEmpty,
              parts[1].allSatisfy({ $0 > 0x20 && $0 != 0x7F }), isVersion(parts[2]) else { return nil }
        return .request(method: text(parts[0]), target: text(parts[1]), version: text(parts[2]))
    }

    /// `HTTP/1.x SP 3DIGIT SP reason`; the last space and the reason may be missing.
    package static func statusLine(_ line: [UInt8]) -> StartLine? {
        let parts = line.split(separator: 0x20, maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count >= 2, isVersion(parts[0]), parts[1].count == 3, let status = decimal(parts[1]), status >= 100 else { return nil }
        return .response(status: status, reason: parts.count == 3 ? text(parts[2]) : "", version: text(parts[0]))
    }

    /// Splits at the first colon and trims the value; a line without a colon is kept as a name.
    package static func headerLine(_ line: some Collection<UInt8>) -> (name: String, value: [UInt8]) {
        guard let colon = line.firstIndex(of: 0x3A) else { return (text(line), []) }
        return (text(line[..<colon]), Array(trimmed(line[line.index(after: colon)...])))
    }

    package static func trimmed<Bytes: Collection<UInt8>>(_ bytes: Bytes) -> Bytes.SubSequence {
        let isBlank: (UInt8) -> Bool = { $0 == 0x20 || $0 == 0x09 }
        guard let first = bytes.firstIndex(where: { !isBlank($0) }) else { return bytes[bytes.endIndex...] }
        var end = first
        var index = first
        while index != bytes.endIndex {
            let next = bytes.index(after: index)
            if !isBlank(bytes[index]) { end = next }
            index = next
        }
        return bytes[first..<end]
    }

    /// Body framing from the headers alone; the caller applies the no-body rules first.
    package static func framing(_ headers: [HTTPHeaderField]) -> BodyFraming {
        let encodings = values(of: "transfer-encoding", in: headers)
        if !encodings.isEmpty {
            let codings = encodings.flatMap(listItems).filter { !$0.isEmpty }.map { $0.lowercased() }
            return codings.last == "chunked" && !codings.dropLast().contains("chunked") ? .chunked : .invalid
        }
        let lengths = values(of: "content-length", in: headers).flatMap(listItems)
        guard let first = lengths.first else { return .none }
        guard let length = decimal(first.utf8), lengths.allSatisfy({ decimal($0.utf8) == length }) else { return .invalid }
        return .length(length)
    }

    /// Hex size up to `;` or trailing blanks; nil when empty, signed, not hex, or too big for Int.
    package static func chunkSize(_ line: [UInt8]) -> Int? {
        let digits = trimmed(line.prefix { $0 != 0x3B })
        guard !digits.isEmpty else { return nil }
        var size = 0
        for byte in digits {
            let digit: UInt8
            switch byte {
            case 0x30...0x39: digit = byte - 0x30
            case 0x41...0x46: digit = byte - 0x37
            case 0x61...0x66: digit = byte - 0x57
            default: return nil
            }
            guard let next = appending(Int(digit), to: size, radix: 16) else { return nil }
            size = next
        }
        return size
    }

    private static func isVersion(_ bytes: ArraySlice<UInt8>) -> Bool {
        guard bytes.count == 8, let last = bytes.last else { return false }
        return bytes.starts(with: Array("HTTP/1.".utf8)) && (0x30...0x39).contains(last)
    }

    /// Digits only: no sign, no blanks, no overflow.
    private static func decimal(_ digits: some Collection<UInt8>) -> Int? {
        guard !digits.isEmpty else { return nil }
        var value = 0
        for byte in digits {
            guard (0x30...0x39).contains(byte), let next = appending(Int(byte - 0x30), to: value, radix: 10) else { return nil }
            value = next
        }
        return value
    }

    private static func appending(_ digit: Int, to value: Int, radix: Int) -> Int? {
        let scaled = value.multipliedReportingOverflow(by: radix)
        let sum = scaled.partialValue.addingReportingOverflow(digit)
        return scaled.overflow || sum.overflow ? nil : sum.partialValue
    }

    /// Names compare without case and without the stray blank before the colon that some servers send.
    private static func values(of name: String, in headers: [HTTPHeaderField]) -> [String] {
        headers.filter { $0.name.trimmingCharacters(in: .whitespaces).lowercased() == name }.map(\.value)
    }

    private static func listItems(_ value: String) -> [String] {
        value.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
    }
}
