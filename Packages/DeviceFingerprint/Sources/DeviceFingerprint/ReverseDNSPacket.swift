import Foundation

/// One DNS question for the name of an IPv4 address (PTR), and the reader for its answer.
public enum ReverseDNSPacket {
    public enum Answer: Equatable, Sendable {
        case name(String)
        /// The server answered that it has no name.
        case none
    }

    public static func query(ipv4: String, id: UInt16) -> Data? {
        let parts = ipv4.split(separator: ".", omittingEmptySubsequences: false).compactMap { UInt8($0) }
        guard parts.count == 4, ipv4.split(separator: ".").count == 4 else { return nil }
        var data = Data([UInt8(id >> 8), UInt8(id & 0xFF), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0])
        for label in parts.reversed().map(String.init) + ["in-addr", "arpa"] {
            data.append(UInt8(label.utf8.count))
            data.append(contentsOf: Array(label.utf8))
        }
        data.append(contentsOf: [0, 0, 12, 0, 1])
        return data
    }

    /// Nil for anything that is not a well-formed answer to `id`. With several names the smallest is used, so the result is stable.
    /// A wildcard such as "*.lan" is the router's catch-all entry, not the name of a device.
    public static func answer(from data: Data, id: UInt16) -> Answer? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12, word(bytes, 0) == id, bytes[2] & 0x80 != 0 else { return nil }
        // Any error code is still an answer: routers refuse or fail a question for an address they have no name for.
        guard bytes[3] & 0x0F == 0 else { return Answer.none }
        var offset = 12
        for _ in 0..<word(bytes, 4) {
            guard let next = name(bytes, at: offset)?.next, next + 4 <= bytes.count else { return nil }
            offset = next + 4
        }
        var names: [String] = []
        for _ in 0..<word(bytes, 6) {
            guard let next = name(bytes, at: offset)?.next, next + 10 <= bytes.count else { return nil }
            let length = Int(word(bytes, next + 8)), start = next + 10
            guard start + length <= bytes.count else { return nil }
            if word(bytes, next) == 12, let found = name(bytes, at: start)?.text, !found.isEmpty, !found.hasPrefix("*") { names.append(found) }
            offset = start + length
        }
        return names.min().map(Answer.name) ?? Answer.none
    }

    private static func word(_ bytes: [UInt8], _ at: Int) -> UInt16 { UInt16(bytes[at]) << 8 | UInt16(bytes[at + 1]) }

    /// A name with its compression pointers followed, and the offset after it. Jumps are counted, so a looping packet ends.
    private static func name(_ bytes: [UInt8], at start: Int) -> (text: String, next: Int)? {
        var labels: [String] = [], offset = start, next: Int?, jumps = 0, length = 0
        while offset < bytes.count {
            let size = Int(bytes[offset])
            if size == 0 { return (labels.joined(separator: "."), next ?? offset + 1) }
            if size & 0xC0 == 0xC0 {
                guard offset + 1 < bytes.count, jumps < 8 else { return nil }
                if next == nil { next = offset + 2 }
                offset = (size & 0x3F) << 8 | Int(bytes[offset + 1])
                jumps += 1
                continue
            }
            length += size + 1
            guard size < 64, length <= 255, offset + 1 + size <= bytes.count else { return nil }
            guard let label = String(bytes: bytes[(offset + 1)..<(offset + 1 + size)], encoding: .utf8) else { return nil }
            labels.append(label.removingControls)
            offset += 1 + size
        }
        return nil
    }
}
