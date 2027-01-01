import Foundation
import Testing
@testable import DeviceFingerprint

@Suite("Reverse DNS packet")
struct ReverseDNSPacketTests {
    private func reply(_ rdata: [UInt8], code: UInt8 = 0, answers: UInt8 = 1) -> Data {
        var data = ReverseDNSPacket.query(ipv4: "192.0.2.7", id: 0x1234)!
        data[2] = 0x81
        data[3] = 0x80 | code
        data[7] = answers
        if answers > 0 { data.append(contentsOf: [0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, UInt8(rdata.count)] + rdata) }
        return data
    }

    @Test func questionReversesTheAddress() {
        let data = ReverseDNSPacket.query(ipv4: "192.0.2.7", id: 0x1234)!
        #expect(String(bytes: data[12...], encoding: .utf8)?.hasPrefix("\u{1}7\u{1}2\u{1}0\u{3}192\u{7}in-addr\u{4}arpa") == true)
        for bad in ["", "1.2.3", "1.2.3.4.5", "300.1.1.1", "fe80::1", "1..2.3"] { #expect(ReverseDNSPacket.query(ipv4: bad, id: 1) == nil) }
    }

    @Test func readsTheName() {
        let name = [UInt8(5)] + Array("Watch".utf8) + [3] + Array("lan".utf8) + [0]
        #expect(ReverseDNSPacket.reply(from: reply(name), id: 0x1234)?.answer == .name("Watch.lan"))
        #expect(ReverseDNSPacket.reply(from: reply(name), id: 0x9999) == nil)
        #expect(ReverseDNSPacket.reply(from: reply([], code: 3, answers: 0), id: 0x1234)?.answer == ReverseDNSPacket.Answer.none)
        #expect(ReverseDNSPacket.reply(from: reply([], code: 2, answers: 0), id: 0x1234)?.answer == ReverseDNSPacket.Answer.none)
        #expect(ReverseDNSPacket.reply(from: reply([], answers: 0), id: 0x1234)?.answer == ReverseDNSPacket.Answer.none)
    }

    @Test func aWildcardIsNoName() {
        let wildcard = [UInt8(1)] + Array("*".utf8) + [3] + Array("lan".utf8) + [0]
        #expect(ReverseDNSPacket.reply(from: reply(wildcard), id: 0x1234)?.answer == ReverseDNSPacket.Answer.none)
    }

    @Test func brokenPacketsNeverCrash() {
        let loop = reply([0xC0, 40])
        for id in 0..<loop.count { _ = ReverseDNSPacket.reply(from: loop.prefix(id), id: 0x1234) }
        let selfPointer = UInt8(ReverseDNSPacket.query(ipv4: "192.0.2.7", id: 1)!.count + 12)
        #expect(ReverseDNSPacket.reply(from: reply([0xC0, selfPointer]), id: 0x1234)?.answer == ReverseDNSPacket.Answer.none)
        for seed in 0..<400 {
            var bytes = [UInt8](loop)
            bytes[2 + seed % (bytes.count - 2)] = UInt8(truncatingIfNeeded: seed &* 37)
            _ = ReverseDNSPacket.reply(from: Data(bytes), id: 0x1234)
        }
    }

    private func label(_ name: String) -> [UInt8] { name.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0] }

    /// A record whose owner is the question's name.
    private func record(_ type: UInt8, _ data: [UInt8], ttl: UInt8 = 60) -> [UInt8] { [0xC0, 12, 0, type, 0, 1, 0, 0, 0, ttl, 0, UInt8(data.count)] + data }

    private func packet(code: UInt8 = 0, answers: [[UInt8]] = [], authority: [[UInt8]] = []) -> Data {
        var data = reply([], code: code, answers: 0)
        (data[7], data[9]) = (UInt8(answers.count), UInt8(authority.count))
        return data + Data((answers + authority).flatMap { $0 })
    }

    @Test func everyNameIsKept() {
        let reply = ReverseDNSPacket.reply(from: packet(answers: [record(12, label("plex.lan")), record(12, label("*.lan")), record(12, label("nas.lan"), ttl: 9)]), id: 0x1234)
        #expect(reply?.names == ["nas.lan", "plex.lan"] && reply?.wildcards == ["*.lan"] && reply?.answer == .name("nas.lan") && reply?.code == 0)
        #expect(reply?.records.map(\.text) == ["plex.lan", "*.lan", "nas.lan"] && reply?.records.last?.ttl == 9 && reply?.records.first?.owner == "7.2.0.192.in-addr.arpa")
    }

    @Test func refusalsAndOtherRecordsAreKept() {
        let refused = ReverseDNSPacket.reply(from: packet(code: 5), id: 0x1234)
        #expect(refused?.code == 5 && refused?.codeText == "REFUSED" && refused?.answer == ReverseDNSPacket.Answer.none)
        let numbers: [UInt8] = [1, 2, 3, 4, 5].flatMap { [0, 0, 0, $0] }
        let missing = ReverseDNSPacket.reply(from: packet(code: 3, authority: [record(6, label("ns.lan") + label("admin.lan") + numbers)]), id: 0x1234)
        #expect(missing?.codeText == "NXDOMAIN" && missing?.names.isEmpty == true)
        #expect(missing?.records.map { "\($0.section) \($0.typeText) \($0.text)" } == ["authority SOA ns.lan admin.lan 1 2 3 4 5"])
        let others = ReverseDNSPacket.reply(from: packet(answers: [record(16, [2, 0x68, 0x69, 1, 0x21]), record(1, [192, 0, 2, 9]), record(99, [0xFF, 1]), record(6, [1])]), id: 0x1234)
        #expect(others?.records.map { "\($0.typeText) \($0.text)" } == ["TXT hi !", "A 192.0.2.9", "TYPE99 ff 01", "SOA 01"] && others?.codeText == "NOERROR")
        // A broken authority section does not cost the names before it.
        let cut = ReverseDNSPacket.reply(from: packet(answers: [record(12, label("nas.lan"))], authority: [[0xC0]]), id: 0x1234)
        #expect(cut?.names == ["nas.lan"] && ReverseDNSPacket.reply(from: packet(code: 11), id: 0x1234)?.codeText == "11")
    }

    @Test func aBrokenRecordDoesNotCostTheNamesBeforeIt() {
        let good = record(12, label("nas.lan"))
        for broken in [[0xC0], Array(record(12, label("x.lan")).dropLast(3)), [UInt8](repeating: 0xFF, count: 12)] as [[UInt8]] {
            let reply = ReverseDNSPacket.reply(from: packet(answers: [good, broken]), id: 0x1234)
            #expect(reply?.names == ["nas.lan"] && reply?.records.count == 1 && reply?.isComplete == false)
        }
        #expect(ReverseDNSPacket.reply(from: packet(answers: [good]), id: 0x1234)?.isComplete == true)
        #expect(ReverseDNSPacket.reply(from: packet(answers: [good], authority: [[0xC0]]), id: 0x1234)?.isComplete == false)
    }

    @Test func aLoopingOwnerGivesNothing() {
        var looping = record(12, label("nas.lan"))
        looping[1] = UInt8(packet().count)
        #expect(ReverseDNSPacket.reply(from: packet(answers: [looping]), id: 0x1234) == nil)
    }
}
