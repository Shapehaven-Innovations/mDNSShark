// PacketTunnel/SNIParser.swift
// Shared into the mDNSShark target (pbxproj exception set) so it is unit-tested.
import Foundation

func parseSNI(from buffer: Data) -> String? {
    let bytes = [UInt8](buffer)
    guard bytes.count > 5, bytes[0] == 0x16 else { return nil }
    // Deliberately not requiring bytes.count >= 5 + recLen (the full
    // declared TLS record length) here: a modern TLS 1.3 ClientHello with a
    // post-quantum hybrid key-share extension routinely exceeds one TCP
    // segment (e.g. a real 1554-byte ClientHello arriving as 1460 + 94
    // bytes), and the SNI extension sits well before the end of the
    // record; requiring the whole thing up front discarded a real,
    // already-buffered SNI on every such ClientHello, silently falling
    // back to dstIP. Every later field access below already has its own
    // bounds check (`guard i + ... <= bytes.count`), so parsing just stops
    // and returns nil if we genuinely don't have enough bytes yet to reach
    // the SNI extension, so there is no need for this to be checked twice, and this
    // copy of the check was actively wrong for the truncated-buffer case.
    guard bytes[5] == 0x01 else { return nil }
    var i = 5 + 4
    guard i + 34 < bytes.count else { return nil }
    i += 2 + 32
    let sessionLen = Int(bytes[i]); i += 1 + sessionLen
    guard i + 2 <= bytes.count else { return nil }
    let cipherLen = Int(bytes[i]) << 8 | Int(bytes[i+1]); i += 2 + cipherLen
    guard i + 1 <= bytes.count else { return nil }
    let compLen = Int(bytes[i]); i += 1 + compLen
    guard i + 2 <= bytes.count else { return nil }
    let extTotal = Int(bytes[i]) << 8 | Int(bytes[i+1]); i += 2
    let extEnd = i + extTotal
    while i + 4 <= extEnd && i + 4 <= bytes.count {
        let extType = Int(bytes[i]) << 8 | Int(bytes[i+1])
        let extLen  = Int(bytes[i+2]) << 8 | Int(bytes[i+3])
        i += 4
        if extType == 0x0000 {
            guard i + 5 <= bytes.count else { return nil }
            let nameLen = Int(bytes[i+3]) << 8 | Int(bytes[i+4])
            guard i + 5 + nameLen <= bytes.count else { return nil }
            return String(bytes: Array(bytes[(i+5)..<(i+5+nameLen)]), encoding: .utf8)
        }
        i += extLen
    }
    return nil
}
