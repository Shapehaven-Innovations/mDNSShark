// PacketTunnel/PacketDecoder.swift
// Shared into the mDNSShark target (pbxproj exception set): the tunnel labels packets with it, the app shows their fields.
import Foundation

/// Where the parts of one raw IPv4 or IPv6 packet are.
struct PacketLayout {
    let version: Int
    /// The transport protocol, after any IPv6 extension headers.
    let ipProtocol: UInt8
    let transportStart: Int
    /// The IP packet's own length, so padding after it is never read as payload.
    let end: Int
    /// True for every fragment but the first, which carries no transport header.
    let isLaterFragment: Bool

    init?(_ b: [UInt8]) {
        guard let first = b.first else { return nil }
        if first >> 4 == 4, b.count >= 20 {
            let header = Int(first & 0x0F) * 4
            guard header >= 20, header <= b.count else { return nil }
            version = 4
            ipProtocol = b[9]
            transportStart = header
            let total = b.be16(2)
            end = total >= header ? min(total, b.count) : b.count
            isLaterFragment = b.be16(6) & 0x1FFF != 0
        } else if first >> 4 == 6, b.count >= 40 {
            version = 6
            var next = b[6], at = 40, later = false
            let length = b.be16(4)
            end = length > 0 ? min(40 + length, b.count) : b.count
            // Hop-by-hop, routing, fragment, authentication and destination options.
            while [0, 43, 44, 51, 60].contains(next), at + 8 <= end, !later {
                let size = next == 44 ? 8 : next == 51 ? (Int(b[at + 1]) + 2) * 4 : (Int(b[at + 1]) + 1) * 8
                if next == 44 { later = b.be16(at + 2) & 0xFFF8 != 0 }
                guard at + size <= end else { break }
                next = b[at]
                at += size
            }
            ipProtocol = next
            transportStart = at
            isLaterFragment = later
        } else {
            return nil
        }
    }

    /// The bytes after the TCP or UDP header; nil when there is no such header.
    func payload(_ b: [UInt8]) -> ArraySlice<UInt8>? {
        guard !isLaterFragment else { return nil }
        if ipProtocol == 6, transportStart + 20 <= end {
            let header = Int(b[transportStart + 12] >> 4) * 4
            guard header >= 20, transportStart + header <= end else { return nil }
            return b[(transportStart + header)..<end]
        }
        if ipProtocol == 17, transportStart + 8 <= end { return b[(transportStart + 8)..<end] }
        return nil
    }
}

extension Array where Element == UInt8 {
    func be16(_ i: Int) -> Int { Int(self[i]) << 8 | Int(self[i + 1]) }
    func be32(_ i: Int) -> UInt32 { UInt32(be16(i)) << 16 | UInt32(be16(i + 2)) }
}

/// What a payload is, read from its first bytes and never from the port.
enum PayloadContent {
    private static let methods: Set<String> = ["GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"]
    static let clientHello = "TLS ClientHello"

    /// Nil when the first bytes are none of these, as in the middle of a transfer.
    static func label(tcp payload: ArraySlice<UInt8>) -> String? {
        let b = Array(payload.prefix(256))
        guard b.count >= 4 else { return nil }
        if (20...23).contains(b[0]), b[1] == 3, b[2] <= 4 { return tls(b) }
        guard b[0] >= 0x41, b[0] <= 0x5A else { return nil }
        let line = String(bytes: b.prefix { $0 >= 0x20 && $0 < 0x7F }.prefix(120), encoding: .utf8) ?? ""
        if line.hasPrefix("SSH-") || line.hasPrefix("HTTP/1.") || line.hasPrefix("RTSP/1.") { return line }
        if line.hasPrefix("PRI * HTTP/2") { return "HTTP/2 connection preface" }
        guard let method = line.split(separator: " ", maxSplits: 1).first, methods.contains(String(method)) else { return nil }
        return line
    }

    private static func tls(_ b: [UInt8]) -> String {
        switch b[0] {
        case 20: return "TLS ChangeCipherSpec"
        case 21: return "TLS Alert"
        case 23: return "TLS ApplicationData"
        default:
            guard b.count > 5 else { return "TLS Handshake" }
            switch b[5] {
            case 1: return clientHello
            case 2: return "TLS ServerHello"
            default: return "TLS Handshake"
            }
        }
    }

    /// Only the first packets of a QUIC connection name its version; later ones look like any UDP payload.
    static func label(udp payload: ArraySlice<UInt8>) -> String? {
        let b = Array(payload.prefix(5))
        guard b.count == 5, b[0] & 0xC0 == 0xC0 else { return nil }
        switch b.be32(1) {
        case 1: return "QUIC version 1"
        case 0x6B33_43CF: return "QUIC version 2"
        default: return nil
        }
    }
}

/// A DNS or mDNS message as text, bounds-checked by `DNSResponseParser.readName`.
struct DNSMessage {
    struct Answer: Equatable {
        let name: String, type: String, value: String, ttl: UInt32
    }

    /// The transaction ID, which a reply repeats.
    let id: Int
    let isResponse: Bool
    let responseCode: Int
    let question: (name: String, type: String)?
    let answers: [Answer]
    /// True when the message announces answers that could not be read.
    let hasUnreadAnswers: Bool

    /// Enough for any real reply, and a bound for a hostile one.
    private static let maxAnswers = 64

    init?(_ dns: [UInt8]) {
        guard dns.count >= 12 else { return nil }
        id = dns.be16(0)
        isResponse = dns[2] & 0x80 != 0
        responseCode = Int(dns[3] & 0x0F)
        var at = 12, first: (String, String)?, found: [Answer] = [], isWhole = true
        for index in 0..<min(dns.be16(4), 16) {
            guard let name = DNSResponseParser.readName(dns, at: at), name.next + 4 <= dns.count else { isWhole = false; break }
            if index == 0 { first = (name.name, Self.typeName(dns.be16(name.next))) }
            at = name.next + 4
        }
        if isWhole {
            for _ in 0..<min(dns.be16(6), Self.maxAnswers) {
                guard let name = DNSResponseParser.readName(dns, at: at), name.next + 10 <= dns.count else { break }
                let type = dns.be16(name.next), length = dns.be16(name.next + 8), data = name.next + 10
                guard data + length <= dns.count else { break }
                found.append(Answer(name: name.name, type: Self.typeName(type), value: Self.value(dns, type: type, at: data, length: length),
                                    ttl: dns.be32(name.next + 4)))
                at = data + length
            }
        }
        question = first.map { (name: $0.0, type: $0.1) }
        answers = found
        hasUnreadAnswers = found.count < min(dns.be16(6), Self.maxAnswers)
    }

    /// One line for the packet list, for example "Response: example.com A 93.184.216.34".
    var summary: String {
        guard isResponse else { return question.map { "Query: \($0.name) \($0.type)" } ?? "DNS query" }
        let name = question?.name ?? answers.first?.name ?? ""
        let start = name.isEmpty ? "DNS response" : "Response: \(name)"
        if responseCode != 0 { return "\(start) \(Self.codeName(responseCode))" }
        guard !answers.isEmpty else { return "\(start) \(hasUnreadAnswers ? "answers not readable" : "no answer")" }
        let shown = answers.prefix(3).map { "\($0.type) \($0.value)" }.joined(separator: ", ")
        return "\(start) \(shown)" + (answers.count > 3 ? ", \(answers.count - 3) more" : "")
    }

    /// The addresses this reply gives for the name that was asked, aliases included.
    var addresses: [String] {
        guard let question else { return [] }
        var names: Set = [question.name.lowercased()], found: [String] = []
        // An alias comes before the address it leads to.
        for answer in answers where names.contains(answer.name.lowercased()) {
            if answer.type == "CNAME" { names.insert(answer.value.lowercased()) }
            if answer.type == "A" || answer.type == "AAAA" { found.append(answer.value) }
        }
        return found
    }

    static func codeName(_ code: Int) -> String {
        [1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"][code] ?? "RCODE \(code)"
    }

    static func typeName(_ type: Int) -> String {
        [1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"][type] ?? "TYPE\(type)"
    }

    private static func value(_ dns: [UInt8], type: Int, at: Int, length: Int) -> String {
        switch type {
        case 1 where length == 4: return dns[at..<(at + 4)].map(String.init).joined(separator: ".")
        case 28 where length == 16: return PacketParser.ipv6String(dns[at..<(at + 16)])
        case 2, 5, 12: return DNSResponseParser.readName(dns, at: at)?.name ?? "\(length) bytes"
        case 33 where length > 6: return DNSResponseParser.readName(dns, at: at + 6).map { "\($0.name):\(dns.be16(at + 4))" } ?? "\(length) bytes"
        case 15 where length > 2: return DNSResponseParser.readName(dns, at: at + 2)?.name ?? "\(length) bytes"
        case 16 where length > 1:
            let text = dns[(at + 1)..<(at + min(length, 1 + Int(dns[at])))]
            return String(bytes: text, encoding: .utf8) ?? "\(length) bytes"
        default: return "\(length) bytes"
        }
    }
}
