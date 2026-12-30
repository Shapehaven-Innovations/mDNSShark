// mDNSSharkTests/PacketFieldsTests.swift
import Testing
import Foundation
import HTTPExchange
@testable import mDNSShark

@Suite("Packet decoding from content")
struct PacketFieldsTests {
    private func ipv4(_ proto: UInt8, _ body: [UInt8], fragment: Int = 0x4000, src: [UInt8] = [100, 64, 0, 1], dst: [UInt8] = [93, 184, 216, 34]) -> [UInt8] {
        let total = 20 + body.count
        return [0x45, 0, UInt8(total >> 8), UInt8(total & 255), 0x12, 0x34, UInt8(fragment >> 8), UInt8(fragment & 255), 64, proto, 0xAB, 0xCD] + src + dst + body
    }

    private func tcp(_ payload: [UInt8], from: Int = 52_000, to: Int = 443, flags: UInt8 = 0x18, options: [UInt8] = []) -> [UInt8] {
        [UInt8(from >> 8), UInt8(from & 255), UInt8(to >> 8), UInt8(to & 255), 0, 0, 0, 9, 0, 0, 1, 0, UInt8((20 + options.count) / 4) << 4, flags, 0xFF, 0xFF, 0, 0, 0, 0]
            + options + payload
    }

    private func udp(_ payload: [UInt8], from: Int = 53, to: Int = 50_000) -> [UInt8] {
        [UInt8(from >> 8), UInt8(from & 255), UInt8(to >> 8), UInt8(to & 255), 0, UInt8(8 + payload.count), 0, 0] + payload
    }

    /// example.com asked; answered with an alias and an address, both by compressed names.
    private let reply: [UInt8] = [0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, 7] + Array("example".utf8) + [3] + Array("com".utf8) + [0, 0, 1, 0, 1]
        + [0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 6, 3] + Array("cdn".utf8) + [0xC0, 12]
        + [0xC0, 41, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 93, 184, 216, 34]

    private func parse(_ bytes: [UInt8], _ direction: PacketDirection = .outbound) -> PacketModel {
        PacketParser.parse(Data(bytes), frameNumber: 1, direction: direction, isReconstructed: false)
    }

    /// A ClientHello with only a server name extension.
    private func clientHello(_ name: String) -> [UInt8] {
        let n = Array(name.utf8), list = [0, UInt8(n.count + 3), 0, 0, UInt8(n.count)] + n, ext = [0, 0, 0, UInt8(list.count)] + list
        let body = [3, 3] + [UInt8](repeating: 7, count: 32) + [0, 0, 2, 0x13, 1, 1, 0, 0, UInt8(ext.count)] + ext
        return [0x16, 3, 1, 0, UInt8(body.count + 4), 1, 0, 0, UInt8(body.count)] + body
    }

    @Test func dnsRepliesShowTheirAnswers() throws {
        let packet = parse(ipv4(17, udp(reply), src: [8, 8, 8, 8], dst: [100, 64, 0, 1]), .inbound)
        #expect(packet.info == "Response: example.com CNAME cdn.example.com, A 93.184.216.34")
        var failed = reply; failed[3] = 0x83; failed[7] = 0
        #expect(DNSMessage(failed)?.summary == "Response: example.com NXDOMAIN")
        failed[3] = 0x80
        #expect(DNSMessage(failed)?.summary == "Response: example.com no answer")
        #expect(DNSMessage(reply)?.answers.map(\.ttl) == [60, 300])
        for count in 0..<reply.count { _ = DNSMessage(Array(reply.prefix(count)))?.summary }
        for index in reply.indices { var bad = reply; bad[index] = 0xFF; _ = DNSMessage(bad)?.summary }
    }

    @Test func contentIsReadFromBytesNotPorts() {
        #expect(parse(ipv4(6, tcp(clientHello("example.com"), to: 8_883))).info == "[PSH, ACK] TLS ClientHello")
        #expect(parse(ipv4(6, tcp(Array("SSH-2.0-dropbear\r\n".utf8), from: 22))).info == "[PSH, ACK] SSH-2.0-dropbear")
        #expect(parse(ipv4(6, tcp(Array("GET / HTTP/1.1\r\nHost: a\r\n".utf8), to: 9_999))).info == "[PSH, ACK] GET / HTTP/1.1")
        #expect(parse(ipv4(6, tcp([0xDE, 0xAD, 0xBE, 0xEF], to: 80))).info == "[PSH, ACK]")
        #expect(parse(ipv4(6, tcp([], flags: 0x02))).info == "[SYN]")
        #expect(parse(ipv4(17, udp([0xC3, 0, 0, 0, 1, 8], from: 50_000, to: 443))).info == "QUIC version 1, UDP 50000 → 443")
    }

    @Test func laterFragmentsHaveNoPortsAndIPv6HeadersAreFollowed() {
        let later = parse(ipv4(17, [0, 53, 0, 53, 1, 2, 3, 4], fragment: 185))
        #expect(later.sourcePort == nil && later.protocolName == "UDP" && later.info == "Later fragment")
        let segment = tcp([])
        let v6 = [0x60, 0, 0, 0, 0, UInt8(8 + segment.count), 0, 64] + [UInt8](repeating: 1, count: 32) + [6, 0, 1, 4, 0, 0, 0, 0] + segment
        #expect(parse(v6).protocolName == "HTTPS" && parse(v6).destinationPort == 443)
        for count in 0..<v6.count { _ = PacketFields.groups(Array(v6.prefix(count))) }
    }

    @Test func headerFieldsAreLiteral() throws {
        let options: [UInt8] = [2, 4, 5, 180, 1, 3, 3, 6, 4, 2, 0, 0]
        let groups = PacketFields.groups(ipv4(6, tcp([], flags: 0x02, options: options)))
        #expect(groups.map(\.title) == ["IPv4", "TCP"])
        let fields = Dictionary(groups.flatMap(\.fields).map { ($0.label, $0.value) }, uniquingKeysWith: { first, _ in first })
        #expect(fields["Time to live"] == "64" && fields["Identification"] == "0x1234" && fields["Flags"] == "Don't fragment")
        #expect(fields["Sequence number"] == "9" && fields["Acknowledgment"] == "256" && fields["Window"] == "65535")
        #expect(fields["Options"] == "MSS 1460, window scale 6, SACK permitted")
        let hello = PacketFields.groups(ipv4(6, tcp(clientHello("example.com"))))
        #expect(hello.last?.fields.last == .init(label: "Server name", value: "example.com"))
        #expect(PacketFields.groups([]).isEmpty && PacketFields.groups([0x45, 0]).isEmpty)
    }

    @Test("a shared address keeps each connection's own name, and none where DNS gave it several")
    func names() {
        let answer = parse(ipv4(17, udp(reply), src: [8, 8, 8, 8], dst: [100, 64, 0, 1]), .inbound)
        let hello = parse(ipv4(6, tcp(clientHello("www.example.org")))), syn = parse(ipv4(6, tcp([], from: 52_001)))
        var names = PacketNames()
        names.add(answer)
        #expect(names.name(of: syn) == "example.com" && names.name(of: answer) == nil)
        names.add(hello)
        #expect(names.name(of: hello) == "www.example.org" && names.name(of: syn) == "example.com")
        var second = reply; second.replaceSubrange(13..<20, with: Array("another".utf8))
        var more = PacketNames(); more.add(parse(ipv4(17, udp(second), src: [8, 8, 8, 8], dst: [100, 64, 0, 1]), .inbound))
        names.merge(more)
        #expect(names.name(of: syn) == nil && names.name(of: hello) == "www.example.org")
        // An address record for a name that was not asked is no name for that address.
        var stray = reply; stray[48] = 20
        #expect(DNSMessage(stray)?.answers.last?.name == "com" && DNSMessage(stray)?.addresses.isEmpty == true)
    }

    @Test func unreadableAnswersAreNotCalledNoAnswer() {
        #expect(DNSMessage(Array(reply.prefix(30)))?.summary == "Response: example.com answers not readable")
    }

    @Test func aConnectionSearchFindsBothDirectionsOnly() throws {
        let out = parse(ipv4(6, tcp([]))), back = parse(ipv4(6, tcp([], from: 443, to: 52_000), src: [93, 184, 216, 34], dst: [100, 64, 0, 1]), .inbound)
        let other = parse(ipv4(6, tcp([], from: 52_001)))
        let search = try #require(out.connectionSearch)
        #expect(search == "host:93.184.216.34 port:52000" && back.connectionSearch == search)
        #expect(PacketSearch.packets([out, other, back], matching: search).map(\.id) == [out.id, back.id])
        let v6 = PacketModel(frameNumber: 1, sourceIP: "fd00::1", destinationIP: "2001:db8::1", sourcePort: 5_000, destinationPort: 443,
                             protocolName: "HTTPS", length: 60, info: "", hexDump: "")
        #expect(PacketSearch.packets([v6, out], matching: try #require(v6.connectionSearch)).map(\.id) == [v6.id])
    }
}
