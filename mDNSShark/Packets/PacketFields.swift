// mDNSShark/Packets/PacketFields.swift
import Foundation

/// One raw packet's headers and message, field by field, for the detail page.
struct PacketFields {
    struct Field: Hashable { let label: String, value: String }
    struct Group: Hashable { let title: String, fields: [Field] }

    /// Empty for bytes that are no IP packet. `b` may be cut after the headers; lengths come from the headers.
    static func groups(_ b: [UInt8]) -> [Group] {
        guard let layout = PacketLayout(b) else { return [] }
        var groups = [layout.version == 4 ? ipv4(b) : ipv6(b, layout)]
        guard !layout.isLaterFragment else { return groups }
        let at = layout.transportStart
        if layout.ipProtocol == 6, at + 20 <= layout.end { groups.append(tcp(b, at, layout.end)) }
        if layout.ipProtocol == 17, at + 8 <= layout.end {
            groups.append(Group(title: "UDP", fields: [
                Field(label: "Source port", value: String(b.be16(at))), Field(label: "Destination port", value: String(b.be16(at + 2))),
                Field(label: "Length", value: "\(b.be16(at + 4)) bytes"), Field(label: "Checksum", value: hex(b.be16(at + 6)))
            ]))
        }
        guard let payload = layout.payload(b), !payload.isEmpty else { return groups }
        if layout.ipProtocol == 17, [b.be16(at), b.be16(at + 2)].contains(where: { $0 == 53 || $0 == 5353 }) {
            if let message = DNSMessage(Array(payload)) { groups.append(dns(message)) }
        } else if let label = layout.ipProtocol == 6 ? PayloadContent.label(tcp: payload) : PayloadContent.label(udp: payload) {
            var fields = [Field(label: "Type", value: label)]
            if label == PayloadContent.clientHello, let name = parseSNI(from: Data(payload)) { fields.append(Field(label: "Server name", value: name)) }
            groups.append(Group(title: "Content", fields: fields))
        }
        return groups
    }

    private static func hex(_ value: Int) -> String { String(format: "0x%04x", value) }

    private static func ipv4(_ b: [UInt8]) -> Group {
        let fragment = b.be16(6)
        var flags: [String] = []
        if fragment & 0x4000 != 0 { flags.append("Don't fragment") }
        if fragment & 0x2000 != 0 { flags.append("More fragments") }
        var fields = [
            Field(label: "Header length", value: "\(Int(b[0] & 0x0F) * 4) bytes"), Field(label: "Total length", value: "\(b.be16(2)) bytes"),
            Field(label: "Identification", value: hex(b.be16(4))), Field(label: "Flags", value: flags.isEmpty ? "None" : flags.joined(separator: ", ")),
            Field(label: "Time to live", value: String(b[8])), Field(label: "Protocol", value: name(b[9])), Field(label: "Checksum", value: hex(b.be16(10)))
        ]
        if fragment & 0x1FFF != 0 { fields.insert(Field(label: "Fragment offset", value: "\((fragment & 0x1FFF) * 8) bytes"), at: 4) }
        return Group(title: "IPv4", fields: fields)
    }

    private static func ipv6(_ b: [UInt8], _ layout: PacketLayout) -> Group {
        Group(title: "IPv6", fields: [
            Field(label: "Payload length", value: "\(b.be16(4)) bytes"), Field(label: "Hop limit", value: String(b[7])),
            Field(label: "Extension headers", value: "\(layout.transportStart - 40) bytes"), Field(label: "Protocol", value: name(layout.ipProtocol))
        ])
    }

    private static func name(_ number: UInt8) -> String { [1: "ICMP (1)", 6: "TCP (6)", 17: "UDP (17)", 58: "ICMPv6 (58)"][number] ?? String(number) }

    private static func tcp(_ b: [UInt8], _ at: Int, _ end: Int) -> Group {
        let header = Int(b[at + 12] >> 4) * 4
        let names = ["FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"].enumerated().filter { b[at + 13] >> UInt8($0.offset) & 1 == 1 }.map(\.element)
        var fields = [
            Field(label: "Source port", value: String(b.be16(at))), Field(label: "Destination port", value: String(b.be16(at + 2))),
            Field(label: "Sequence number", value: String(b.be32(at + 4))), Field(label: "Acknowledgment", value: String(b.be32(at + 8))),
            Field(label: "Header length", value: "\(header) bytes"), Field(label: "Flags", value: names.isEmpty ? "None" : names.joined(separator: ", ")),
            Field(label: "Window", value: String(b.be16(at + 14))), Field(label: "Checksum", value: hex(b.be16(at + 16)))
        ]
        let options = header >= 20 && at + header <= end ? tcpOptions(b[(at + 20)..<(at + header)]) : []
        if !options.isEmpty { fields.append(Field(label: "Options", value: options.joined(separator: ", "))) }
        return Group(title: "TCP", fields: fields)
    }

    private static func tcpOptions(_ slice: ArraySlice<UInt8>) -> [String] {
        let b = Array(slice)
        var out: [String] = [], i = 0
        while i < b.count, b[i] != 0 {
            if b[i] == 1 { i += 1; continue }
            guard i + 1 < b.count, b[i + 1] >= 2, i + Int(b[i + 1]) <= b.count else { break }
            let size = Int(b[i + 1])
            switch (b[i], size) {
            case (2, 4): out.append("MSS \(b.be16(i + 2))")
            case (3, 3): out.append("window scale \(b[i + 2])")
            case (4, 2): out.append("SACK permitted")
            case (5, _): out.append("SACK")
            case (8, 10): out.append("timestamps")
            default: out.append("option \(b[i])")
            }
            i += size
        }
        return out
    }

    private static func dns(_ message: DNSMessage) -> Group {
        var fields = [Field(label: "Message", value: message.isResponse ? "Response" : "Query")]
        if message.isResponse { fields.append(Field(label: "Status", value: message.responseCode == 0 ? "NOERROR" : DNSMessage.codeName(message.responseCode))) }
        if let question = message.question { fields.append(Field(label: "Question", value: "\(question.name) \(question.type)")) }
        fields += message.answers.map { Field(label: "\($0.type), TTL \($0.ttl) s", value: $0.value) }
        return Group(title: "DNS", fields: fields)
    }
}

/// Names seen in this capture. A connection has the server name of its TLS handshake. Any other packet gets the name DNS replies gave its
/// address, and none when they gave several, as for a shared address.
struct PacketNames: Equatable {
    private var byConnection: [String: String] = [:]
    private var byAddress: [String: Set<String>] = [:]
    private var remotes: Set<String> = []

    func hasPackets(with address: String) -> Bool { remotes.contains(address) }

    func name(of packet: PacketModel) -> String? {
        if let search = packet.connectionSearch, let name = byConnection[search] { return name }
        guard let names = byAddress[packet.remoteIP], names.count == 1 else { return nil }
        return names.first
    }

    mutating func add(_ packet: PacketModel) {
        remotes.insert(packet.remoteIP)
        guard !packet.isDecryptedRequest else { return }
        if packet.protocolName == "DNS", packet.direction == .inbound {
            let bytes = HexDump.bytes(stored: packet.hexDump)
            guard let payload = PacketLayout(bytes)?.payload(bytes), let message = DNSMessage(Array(payload)),
                  let name = message.question?.name, !name.isEmpty else { return }
            for address in message.addresses { byAddress[address, default: []].insert(name.lowercased()) }
        } else if packet.direction == .outbound, packet.info.contains(PayloadContent.clientHello), let search = packet.connectionSearch {
            let bytes = HexDump.bytes(stored: packet.hexDump)
            guard let payload = PacketLayout(bytes)?.payload(bytes), let name = parseSNI(from: Data(payload)) else { return }
            byConnection[search] = name
        }
    }

    mutating func merge(_ other: PacketNames) {
        byConnection.merge(other.byConnection) { $1 }
        byAddress.merge(other.byAddress) { $0.union($1) }
        remotes.formUnion(other.remotes)
    }
}

extension PacketModel {
    /// The other end of this packet, seen from the phone.
    var remoteIP: String { direction == .outbound ? destinationIP : sourceIP }

    /// A search that finds this packet's connection; nil without ports.
    var connectionSearch: String? {
        guard let port = direction == .outbound ? sourcePort : destinationPort else { return nil }
        return "host:\(remoteIP) port:\(port)"
    }
}
