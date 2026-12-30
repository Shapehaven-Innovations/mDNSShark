import Foundation
import Testing
@testable import mDNSShark

@Suite("LocalDNSAnswer keeps private reverse lookups on the phone")
struct LocalDNSAnswerTests {
    private static let ptr: UInt16 = 12

    private func query(_ name: String, type: UInt16 = ptr, flags: [UInt8] = [0x01, 0x00], questions: UInt8 = 1) -> Data {
        var bytes: [UInt8] = [0x12, 0x34] + flags + [0, questions, 0, 0, 0, 0, 0, 0]
        for label in name.split(separator: ".") { bytes += [UInt8(label.utf8.count)] + Array(label.utf8) }
        return Data(bytes + [0, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1])
    }

    private func isAnswered(_ name: String, type: UInt16 = ptr, resolver: String = "8.8.8.8", lanSubnet: LANIPv4Route? = nil) -> Bool {
        LocalDNSAnswer.localReply(toQuery: query(name, type: type), resolverIP: resolver, lanSubnet: lanSubnet) != nil
    }

    @Test func ptrForPrivateAddressToPublicResolverIsNXDOMAIN() throws {
        let sent = query("1.1.168.192.in-addr.arpa")
        let reply = try #require(LocalDNSAnswer.localReply(toQuery: sent, resolverIP: "8.8.8.8", lanSubnet: nil))
        #expect([UInt8](reply.prefix(12)) == [0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0])
        #expect(reply.dropFirst(12) == sent.dropFirst(12))
    }

    /// iOS adds an EDNS record; the reply carries the question only, as its counts say.
    @Test func additionalRecordsAreNotCopied() throws {
        var sent = query("1.1.168.192.in-addr.arpa")
        let questionEnd = sent.count
        sent[11] = 1
        sent.append(contentsOf: [0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0])
        let reply = try #require(LocalDNSAnswer.localReply(toQuery: sent, resolverIP: "8.8.8.8", lanSubnet: nil))
        #expect(reply.count == questionEnd)
        #expect(reply[11] == 0)
    }

    @Test func dnsSDBrowseNameUnderPrivateZoneIsAnswered() {
        #expect(isAnswered("lb._dns-sd._udp.0.8.168.192.in-addr.arpa"))
        #expect(isAnswered("LB._dns-sd._udp.0.8.168.192.IN-ADDR.ARPA"))
    }

    @Test(arguments: ["1.0.64.100.in-addr.arpa", "1.0.127.100.in-addr.arpa", "1.1.254.169.in-addr.arpa", "1.0.0.127.in-addr.arpa",
                      "1.0.16.172.in-addr.arpa", "1.0.31.172.in-addr.arpa", "4.3.2.10.in-addr.arpa", "10.in-addr.arpa",
                      "1.0.0.8.e.f.ip6.arpa", "1.0.0.d.f.ip6.arpa"])
    func privateZonesAreAnswered(name: String) { #expect(isAnswered(name)) }

    @Test(arguments: ["1.0.15.172.in-addr.arpa", "1.0.32.172.in-addr.arpa", "1.0.63.100.in-addr.arpa", "1.0.128.100.in-addr.arpa",
                      "8.8.8.8.in-addr.arpa", "1.110.in-addr.arpa", "8.b.d.0.1.0.0.2.ip6.arpa", "_services._dns-sd._udp.example.com"])
    func otherNamesAreForwarded(name: String) { #expect(!isAnswered(name)) }

    @Test func resolverOnTheLANIsAsked() {
        let name = "1.1.168.192.in-addr.arpa"
        #expect(!isAnswered(name, resolver: "192.168.8.1"))
        #expect(!isAnswered(name, resolver: "10.20.0.5"))
        let publicLAN = LANIPv4Route(interfaceName: "wifi", address: [203, 0, 113, 20], netmask: [255, 255, 255, 0])
        #expect(!isAnswered(name, resolver: "203.0.113.1", lanSubnet: publicLAN))
        #expect(isAnswered(name, resolver: "203.0.113.1"))
        #expect(isAnswered(name, resolver: "172.32.0.1"))
    }

    @Test func onlyPTRAndANYAreAnswered() {
        #expect(isAnswered("1.1.168.192.in-addr.arpa", type: 255))
        for type: UInt16 in [1, 6, 16, 28, 33] { #expect(!isAnswered("1.1.168.192.in-addr.arpa", type: type)) }
    }

    @Test func responsesAndMalformedQueriesAreForwarded() {
        let name = "1.1.168.192.in-addr.arpa"
        let valid = query(name)
        for data in [query(name, flags: [0x81, 0x80]), query(name, flags: [0x28, 0]), query(name, questions: 2),
                     valid.prefix(20), valid.dropLast(1), valid.prefix(11), Data()] {
            #expect(LocalDNSAnswer.localReply(toQuery: data, resolverIP: "8.8.8.8", lanSubnet: nil) == nil)
        }
    }

    @Test func detailTellsTheLocalAnswerFromServerRepliesAndProxiedTCP() {
        func packet(_ name: String, reconstructed: Bool, source: PacketModel.CaptureSource = .tunnel) -> PacketModel {
            PacketModel(frameNumber: 1, sourceIP: "8.8.8.8", destinationIP: "100.64.0.1", protocolName: name, length: 80, info: "", hexDump: "",
                        direction: .inbound, isReconstructed: reconstructed, captureSource: source)
        }
        #expect(packet("DNS", reconstructed: true).isLocalDNSAnswer)
        #expect(!packet("DNS", reconstructed: false).isLocalDNSAnswer)
        #expect(packet("DNS", reconstructed: false).hasRelayHeaders && packet("UDP", reconstructed: false).hasRelayHeaders)
        #expect(!packet("DNS", reconstructed: true).hasRelayHeaders && !packet("TCP", reconstructed: true).hasRelayHeaders)
        #expect(!packet("TCP", reconstructed: true).isLocalDNSAnswer)
        #expect(!packet("mDNS", reconstructed: true, source: .mdnsListener).isLocalDNSAnswer)
    }
}
