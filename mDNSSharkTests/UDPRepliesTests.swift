// mDNSSharkTests/UDPRepliesTests.swift
import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@Suite("Every reply to a UDP question is kept or counted")
struct UDPRepliesTests {
    /// Two loopback sockets: `count` datagrams go from one to the other, `gap` apart.
    private func replies(_ count: Int, gap: TimeInterval, size: Int = 1, timeout: TimeInterval = 2) async throws -> (kept: [UDPReplies.Reply], more: Int) {
        func open() -> Int32 {
            let sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            var size: Int32 = 262_144
            setsockopt(sock, SOL_SOCKET, SO_SNDBUF, &size, 4)
            setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &size, 4)
            return sock
        }
        let receiver = open(), sender = open()
        defer { close(receiver); close(sender) }
        var address = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        try withUnsafeMutablePointer(to: &address) { pointer in
            try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                try #require(bind(receiver, $0, length) == 0 && getsockname(receiver, $0, &length) == 0)
            }
        }
        let target = address
        let sending = Task {
            for index in 0..<count {
                if index > 0 { try await Task.sleep(for: .seconds(gap)) }
                var target = target
                let bytes = [UInt8](repeating: UInt8(index), count: size)
                withUnsafePointer(to: &target) { pointer in
                    pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = sendto(sender, bytes, bytes.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
                }
            }
        }
        let found = await UDPReplies.collect(receiver, timeout: timeout)
        try await sending.value
        return found
    }

    @Test func twoRepliesAreBothKept() async throws {
        let found = try await replies(2, gap: 0.1)
        #expect(found.kept.map(\.data) == [Data([0]), Data([1])] && found.more == 0)
        #expect(found.kept.allSatisfy { $0.sender == "127.0.0.1" && $0.ttl == 64 })
    }

    @Test func repliesPastEightAreCounted() async throws {
        let found = try await replies(9, gap: 0.01)
        #expect(found.kept.count == 8 && found.more == 1)
    }

    @Test func aBigReplyIsWhole() async throws {
        #expect(try await replies(1, gap: 0, size: 8_000).kept.first?.data.count == 8_000)
    }

    @Test func silenceEndsAtTheTimeout() async throws {
        let started = Date()
        #expect(try await replies(0, gap: 0, timeout: 0.3).kept.isEmpty)
        #expect(Date().timeIntervalSince(started) < 1.5)
    }

    @Test func repliesFromElsewhereGoToTheirOwnAddress() {
        func reply(_ sender: String) -> UDPReplies.Reply { UDPReplies.Reply(data: Data(sender.utf8), sender: sender, ttl: 64) }
        let answers = UDPAnswers((kept: [reply("192.168.1.5"), reply("192.168.1.6"), reply("203.0.113.9")], more: 3), asked: "192.168.1.5") { String(data: $0, encoding: .utf8) }
        #expect(answers.own == ["192.168.1.5"] && answers.others.map(\.ip) == ["192.168.1.6"])
        #expect(answers.incomplete == "8 replies kept, 3 more")
    }
}

@MainActor
@Suite("What a NetBIOS answer gives")
struct NetBIOSAnswerTests {
    private let table = NetBIOSReply(mac: "02:00:5e:00:53:10", names: [NetBIOSName(name: "FRONTDESK-PC", suffix: 0, isGroup: false), NetBIOSName(name: "OFFICE", suffix: 0, isGroup: true)])

    @Test func repliesAreJoined() throws {
        let second = NetBIOSReply(mac: "02:00:5e:00:53:11", names: table.names + [NetBIOSName(name: "FRONTDESK-PC", suffix: 0x20, isGroup: false)])
        let answer = try #require(DeviceEnrichmentCoordinator.enrichment(netBIOS: [table, second, table], ttl: 128, incomplete: "8 replies kept, 1 more"))
        #expect(answer.facts.map { "\($0.label): \($0.value)" } == [
            "Computer name: FRONTDESK-PC", "Workgroup: OFFICE", "Names: FRONTDESK-PC <00> Workstation", "Names: OFFICE <00> Workgroup or domain",
            "Names: FRONTDESK-PC <20> File server", "Received TTL: 128", "Incomplete: 8 replies kept, 1 more"
        ])
        #expect(answer.source == .netBIOS && answer.mac == "02:00:5e:00:53:10" && answer.otherMACs == ["02:00:5e:00:53:11"])
        // A TTL of 128 or 255 is shown and names no system.
        #expect(answer.inferredOS == nil && guessOSFamily(ttl: 128) == nil && guessOSFamily(ttl: 255) == nil)
    }

    @Test func namesWithoutAMACAreKept() {
        #expect(DeviceEnrichmentCoordinator.enrichment(netBIOS: [NetBIOSReply(mac: nil, names: table.names)])?.facts.count == 4)
        #expect(DeviceEnrichmentCoordinator.enrichment(netBIOS: []) == nil)
        #expect(DeviceEnrichmentCoordinator.enrichment(netBIOS: [], ttl: 255)?.facts.map(\.value) == ["255"])
    }

    @Test func theComputerNameIsEvidence() {
        var device = DiscoveredDevice(hostname: "192.0.2.10", ipAddress: "192.0.2.10")
        var expected = device.recognitionEvidence
        expected.add(.hostName, "FRONTDESK-PC")
        device.facts = DeviceEnrichmentCoordinator.enrichment(netBIOS: [table])?.facts ?? []
        #expect(device.recognitionEvidence == expected)
    }
}
