import Foundation

/// One DNS question for the name of an IPv4 address (PTR), and the reader for its answer.
public enum ReverseDNSPacket {
    public enum Answer: Equatable, Sendable {
        case name(String)
        /// The server answered that it has no name.
        case none
    }

    /// One record as received.
    public struct Record: Equatable, Sendable {
        public enum Section: String, CaseIterable, Sendable { case answer, authority, additional }
        public let section: Section
        public let owner: String
        public let type: UInt16
        public let ttl: UInt32
        public let text: String

        public var typeText: String {
            [1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT"][type] ?? "TYPE\(type)"
        }
    }

    /// Everything a server answered.
    public struct Reply: Equatable, Sendable {
        /// Sorted, so the first is the same whatever order the server used.
        public var names: [String]
        /// A wildcard such as "*.lan" is the router's catch-all entry, not the name of a device.
        public var wildcards: [String]
        public var code: Int
        public var records: [Record]
        /// False when a record could not be read; what came before it is kept.
        public var isComplete: Bool

        public init(names: [String] = [], wildcards: [String] = [], code: Int = 0, records: [Record] = [], isComplete: Bool = true) {
            (self.names, self.wildcards, self.code, self.records, self.isComplete) = (names, wildcards, code, records, isComplete)
        }

        public var answer: Answer { names.first.map(Answer.name) ?? .none }
        public var codeText: String { [0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"][code] ?? String(code) }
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

    /// Nil for anything that is not a well-formed answer to `id`. An error code is an answer too: routers refuse or fail a question for
    /// an address they have no name for.
    public static func reply(from data: Data, id: UInt16) -> Reply? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12, word(bytes, 0) == id, bytes[2] & 0x80 != 0 else { return nil }
        var reply = Reply(code: Int(bytes[3] & 0x0F)), offset = 12
        for _ in 0..<word(bytes, 4) {
            guard let next = name(bytes, at: offset)?.next, next + 4 <= bytes.count else {
                reply.isComplete = false
                return reply.code == 0 ? nil : reply
            }
            offset = next + 4
        }
        records: for (section, count) in zip(Record.Section.allCases, [word(bytes, 6), word(bytes, 8), word(bytes, 10)]) {
            for _ in 0..<count {
                guard let owner = name(bytes, at: offset), owner.next + 10 <= bytes.count, case let start = owner.next + 10,
                      case let end = start + Int(word(bytes, owner.next + 8)), end <= bytes.count else {
                    reply.isComplete = false
                    // Without an error code or a record, nothing was answered.
                    if section == .answer, reply.code == 0, reply.records.isEmpty { return nil }
                    break records
                }
                let type = word(bytes, owner.next), ttl = UInt32(word(bytes, owner.next + 4)) << 16 | UInt32(word(bytes, owner.next + 6))
                reply.records.append(Record(section: section, owner: owner.text, type: type, ttl: ttl, text: text(bytes, start..<end, type: type)))
                if section == .answer, reply.code == 0, type == 12, let found = name(bytes, at: start)?.text, !found.isEmpty {
                    if found.hasPrefix("*") { reply.wildcards.append(found) } else if !reply.names.contains(found) { reply.names.append(found) }
                }
                offset = end
            }
        }
        reply.names.sort()
        return reply
    }

    /// The data of a record as text, as hex when its type is not one of these or it is malformed.
    private static func text(_ bytes: [UInt8], _ range: Range<Int>, type: UInt16) -> String {
        let data = bytes[range]
        switch type {
        case 1 where data.count == 4: return data.map(String.init).joined(separator: ".")
        case 2, 5, 12: if let found = name(bytes, at: range.lowerBound) { return found.text }
        case 6:
            if let server = name(bytes, at: range.lowerBound), let mailbox = name(bytes, at: server.next), mailbox.next + 20 <= range.upperBound {
                let numbers = (0..<5).map { String(UInt32(word(bytes, mailbox.next + $0 * 4)) << 16 | UInt32(word(bytes, mailbox.next + $0 * 4 + 2))) }
                return ([server.text, mailbox.text] + numbers).joined(separator: " ")
            }
        case 16:
            var parts: [String] = [], rest = data
            while let length = rest.popFirst() {
                parts.append(SSHKexInit.text(rest.prefix(Int(length))))
                rest = rest.dropFirst(Int(length))
            }
            return parts.joined(separator: " ")
        default: break
        }
        return HTTPBannerParser.hex(Data(data))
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
