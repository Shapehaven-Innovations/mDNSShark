// mDNSShark/Packets/HexDump.swift
import Foundation

enum HexDump {
    /// Offset, hex and ASCII columns, 8 bytes per row so they fit a phone without scrolling.
    static func format(_ bytes: [UInt8]) -> String {
        stride(from: 0, to: bytes.count, by: 8).map { start in
            let row = bytes[start..<min(start + 8, bytes.count)]
            let hex = row.map { String(format: "%02x", $0) }.joined(separator: " ").padding(toLength: 23, withPad: " ", startingAt: 0)
            let text = row.map { $0 >= 32 && $0 < 127 ? String(UnicodeScalar($0)) : "." }.joined()
            return "\(String(format: "%04x", start))  \(hex)  \(text)"
        }
        .joined(separator: "\n")
    }

    /// The bytes of the space-separated hex stored in packets.log, without the line that counts what was left out.
    static func bytes(stored raw: String) -> [UInt8] {
        (raw.split(separator: "\n", maxSplits: 1).first ?? "").split(separator: " ").compactMap { UInt8($0, radix: 16) }
    }

    /// The same for the space-separated hex stored in packets.log. A capped dump ends with a line that counts
    /// the bytes left out; it is shown as is.
    static func format(stored raw: String) -> String {
        let parts = raw.split(separator: "\n", maxSplits: 1)
        let bytes = bytes(stored: raw)
        guard !bytes.isEmpty else { return raw }
        return format(bytes) + (parts.count > 1 ? "\n" + parts[1] : "")
    }
}
