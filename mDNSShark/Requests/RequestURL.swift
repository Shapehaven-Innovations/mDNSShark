// mDNSShark/Requests/RequestURL.swift
import Foundation

/// Reads a typed URL or a Location header. `URL(string:)` escapes a whole component again, valid escapes included,
/// as soon as one character in it needs escaping; this changes only the characters a URL cannot hold.
/// Delimiters are found by code point, because a combining mark after one would hide it from a search by character.
enum RequestURL {
    static func parse(_ text: String, relativeTo base: URL? = nil) -> URL? {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let split = authorityEnd(text)
        guard let start = authority(text[..<split]) else { return nil }
        let escaped = start + escapeRest(text[split...])
        // The strict parse proves nothing is left that the second one, which can take a base, would escape again.
        guard URL(string: escaped, encodingInvalidCharacters: false) != nil else { return nil }
        return URL(string: escaped, relativeTo: base)
    }

    /// Where "scheme://host" or "//host" ends; the start of the text when there is no such part.
    private static func authorityEnd(_ text: String) -> String.Index {
        guard let slashes = text.range(of: "^([A-Za-z][A-Za-z0-9+.-]*:)?//", options: .regularExpression) else { return text.startIndex }
        return text[slashes.upperBound...].unicodeScalars.firstIndex { "/?#".unicodeScalars.contains($0) } ?? text.endIndex
    }

    /// The host is left to Foundation, which also turns international names into their ASCII form.
    private static func authority(_ text: Substring) -> String? {
        guard let slashes = text.range(of: "//") else { return "" }
        let host = text[slashes.upperBound...]
        guard let at = host.unicodeScalars.lastIndex(of: "@") else { return URL(string: String(text))?.absoluteString }
        let start = String(text[..<slashes.upperBound])
        guard let parsed = URL(string: start + host[host.unicodeScalars.index(after: at)...])?.absoluteString, parsed.hasPrefix(start) else { return nil }
        return start + escape(host[..<at], allowed: unreserved + "!$&'()*+,;=:") + "@" + parsed.dropFirst(start.count)
    }

    private static func escapeRest(_ text: Substring) -> String {
        let scalars = text.unicodeScalars
        let hash = scalars.firstIndex(of: "#") ?? text.endIndex
        let mark = scalars[..<hash].firstIndex(of: "?") ?? hash
        var result = escape(text[..<mark], allowed: pathCharacters)
        if mark < hash { result += "?" + escape(text[scalars.index(after: mark)..<hash], allowed: pathCharacters + "?") }
        if hash < text.endIndex { result += "#" + escape(text[scalars.index(after: hash)...], allowed: pathCharacters + "?") }
        return result
    }

    private static let unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    private static let pathCharacters = unreserved + "!$&'()*+,;=:@/"

    /// Keeps every "%XX"; a "%" without two hex digits after it becomes "%25".
    private static func escape(_ text: Substring, allowed: String) -> String {
        let allowed = Set(allowed.utf8), bytes = Array(text.utf8)
        func isHex(_ index: Int) -> Bool {
            guard index < bytes.count else { return false }
            switch bytes[index] {
            case 0x30...0x39, 0x41...0x46, 0x61...0x66: return true
            default: return false
            }
        }
        return bytes.indices.map { index in
            let byte = bytes[index]
            if allowed.contains(byte) || (byte == 0x25 && isHex(index + 1) && isHex(index + 2)) { return String(UnicodeScalar(byte)) }
            return String(format: "%%%02X", byte)
        }.joined()
    }
}
