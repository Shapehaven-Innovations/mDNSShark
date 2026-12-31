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

    private func reply(_ sender: String, _ bytes: [UInt8]) -> UDPReplies.Reply { UDPReplies.Reply(data: Data(bytes), sender: sender, ttl: 64) }

    @Test func repliesFromElsewhereGoToTheirOwnAddress() {
        var answers = UDPAnswers((kept: [reply("192.168.1.5", [0x61]), reply("192.168.1.6", [0x62])], more: 3), asked: "192.168.1.5", port: 137) { String(data: $0, encoding: .utf8) }
        #expect(answers.own == ["a"] && answers.others.map(\.ip) == ["192.168.1.6"] && answers.unread.isEmpty)
        #expect(answers.incomplete == "2 replies kept, 3 more")
        // Several questions are one answer, so the counts add up.
        answers.add(UDPAnswers((kept: Array(repeating: reply("192.168.1.5", [0x61]), count: 8), more: 1), asked: "192.168.1.5", port: 137) { String(data: $0, encoding: .utf8) })
        #expect(answers.incomplete == "10 replies kept, 4 more")
    }

    @Test func aReplyThatCannotBeReadIsShownAsReceived() {
        let kept = [reply("192.168.1.5", [0x82, 0x28]), reply("192.168.1.6", [0xFF]), reply("203.0.113.9", [0x61]), reply("192.168.1.5", [])]
        let answers = UDPAnswers((kept: kept, more: 0), asked: "192.168.1.5", port: 9_999) { $0 == Data([0x61]) ? "a" : nil }
        // An address outside the network has no device, so its reply stays with the one that was asked.
        #expect(answers.unread.map(\.ip) == ["192.168.1.5", "192.168.1.6", "192.168.1.5", "192.168.1.5"] && answers.own.isEmpty && answers.others.isEmpty)
        #expect(answers.unread.map(\.text) == ["UDP 9999 from 192.168.1.5: 82 28", "UDP 9999 from 192.168.1.6: ff", "UDP 9999 from 203.0.113.9: 61", "UDP 9999 from 192.168.1.5: (empty)"])
    }

    @MainActor @Test func anUnreadReplyIsFoldedAndCutLikeAnyValue() throws {
        let long = UDPReplies.text(reply("192.168.1.5", [UInt8](repeating: 0xAB, count: 2_000)), port: 137)
        let fact = try #require(DeviceEnrichmentCoordinator.enrichment(unread: [long], .netBIOS).facts.first)
        #expect(fact.label == "Reply not decoded" && !fact.isMain && fact.isCut && fact.value.hasSuffix("characters)"))
        var fields = EnrichedFields(mac: nil, manufacturer: nil, inferredOS: nil, openPorts: [])
        fields = merge(existing: fields, incoming: [DeviceEnrichmentCoordinator.enrichment(unread: ["ff"], .ubiquitiDiscovery)])
        #expect(fields.manufacturer == nil && fields.inferredOS == nil && fields.facts.count == 1)
    }

    @Test func aDNSReplyThatIsNoAnswerIsHandedOn() async throws {
        let server = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        defer { close(server) }
        var address = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        try withUnsafeMutablePointer(to: &address) { pointer in
            try pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { try #require(bind(server, $0, length) == 0 && getsockname(server, $0, &length) == 0) }
        }
        let answering = Task.detached {
            guard await SocketWait.readable(server, timeout: 2) else { return }
            var buffer = [UInt8](repeating: 0, count: 512), client = sockaddr_in(), size = socklen_t(MemoryLayout<sockaddr_in>.size)
            withUnsafeMutablePointer(to: &client) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    _ = recvfrom(server, &buffer, buffer.count, 0, $0, &size)
                    _ = sendto(server, [0xDE, 0xAD] as [UInt8], 2, 0, $0, size)
                }
            }
        }
        let port = UInt16(bigEndian: address.sin_port), texts = Texts()
        let answer = await RouterNameProbe.lookup(ip: "192.168.1.5", router: "127.0.0.1", port: port, pacer: UDPSendPacer(minimumSpacing: .zero), timeout: 1) {
            await texts.add(UDPReplies.text($0, port: port))
        }
        await answering.value
        #expect(answer == nil)
        #expect(await texts.all == ["UDP \(port) from 127.0.0.1: de ad"])
    }
}

private actor Texts {
    var all: [String] = []
    func add(_ text: String) { all.append(text) }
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
