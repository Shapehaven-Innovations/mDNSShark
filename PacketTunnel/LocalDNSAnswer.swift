// PacketTunnel/LocalDNSAnswer.swift
// Shared into the mDNSShark target (pbxproj exception set) so it is unit-tested.
import Foundation

/// Answers reverse lookups for private addresses on the phone, so a public resolver never learns the local subnet (RFC 6303, RFC 7793).
enum LocalDNSAnswer {
    static let zones: [String] = ["10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa", "0.in-addr.arpa",
                                  "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa"]
        + (16...31).map { "\($0).172.in-addr.arpa" }
        + (64...127).map { "\($0).100.in-addr.arpa" }

    private static let ptrType: UInt16 = 12
    private static let anyType: UInt16 = 255

    /// A resolver on the local network may know these names, so its queries are forwarded.
    static func isLANResolver(_ ip: String, lanSubnet: LANIPv4Route?) -> Bool {
        if lanSubnet?.contains(ip) == true { return true }
        let octets = ip.split(separator: ".").compactMap { UInt8($0) }
        guard octets.count == 4 else { return false }
        switch (octets[0], octets[1]) {
        case (10, _), (172, 16...31), (192, 168), (169, 254): return true
        default: return false
        }
    }

    /// NXDOMAIN for a PTR or ANY query inside a private zone sent to a resolver outside the LAN; nil means forward it.
    static func localReply(toQuery dns: Data, resolverIP: String, lanSubnet: LANIPv4Route?) -> Data? {
        let query = [UInt8](dns)
        // A standard query (QR 0, opcode 0) with exactly one question.
        guard query.count >= 12, query[2] & 0xF8 == 0, query[4] == 0, query[5] == 1,
              let question = DNSResponseParser.readName(query, at: 12), question.next + 4 <= query.count else { return nil }
        let type = UInt16(query[question.next]) << 8 | UInt16(query[question.next + 1])
        guard type == ptrType || type == anyType else { return nil }
        let name = question.name.lowercased()
        guard zones.contains(where: { name == $0 || name.hasSuffix("." + $0) }),
              !isLANResolver(resolverIP, lanSubnet: lanSubnet) else { return nil }

        // Same ID and question; QR set, RD copied, RA set, RCODE 3.
        var reply = Data(query[0..<2])
        reply.append(contentsOf: [0x80 | (query[2] & 0x01), 0x83, 0, 1, 0, 0, 0, 0, 0, 0])
        reply.append(contentsOf: query[12..<(question.next + 4)])
        return reply
    }
}
