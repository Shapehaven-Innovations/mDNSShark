import Foundation
import Testing
@testable import mDNSShark

@Suite("SiteTracker names connections from DNS answers and ClientHellos")
struct SiteTrackerTests {
    private static let start = Date(timeIntervalSince1970: 1_800_000_000)
    private static let device: [UInt8] = [100, 64, 0, 1]
    private static let site: [UInt8] = [203, 0, 113, 10]
    private static let syn: UInt8 = 0x02, ack: UInt8 = 0x10, finAck: UInt8 = 0x11, rst: UInt8 = 0x04

    private let tracker = SiteTracker(captureStart: start)

    // MARK: - Packets

    private static func pair(_ value: Int) -> [UInt8] { [UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)] }

    private static func ip(_ proto: UInt8, _ body: [UInt8], from: [UInt8], to: [UInt8]) -> Data {
        Data([0x45, 0] + pair(20 + body.count) + [0, 0, 0, 0, 64, proto, 0, 0] + from + to + body)
    }

    private func tcp(_ flags: UInt8, seq: UInt32 = 0, _ payload: [UInt8] = [], to address: [UInt8] = site, port: Int = 443, from devicePort: Int = 50_000,
                     inbound: Bool = false, at seconds: Double = 0, in other: SiteTracker? = nil) {
        let ports = inbound ? Self.pair(port) + Self.pair(devicePort) : Self.pair(devicePort) + Self.pair(port)
        let body = ports + [UInt8(seq >> 24), UInt8(seq >> 16 & 0xFF), UInt8(seq >> 8 & 0xFF), UInt8(seq & 0xFF)]
            + [0, 0, 0, 0, 0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0] + payload
        (other ?? tracker).observe(rawIP: Self.ip(6, body, from: inbound ? address : Self.device, to: inbound ? Self.device : address),
                                   direction: inbound ? .inbound : .outbound, at: Self.start + seconds)
    }

    private func udp(_ payload: [UInt8], remote: [UInt8], port: Int, from devicePort: Int = 60_000, inbound: Bool = false, at seconds: Double = 0) {
        let ports = inbound ? Self.pair(port) + Self.pair(devicePort) : Self.pair(devicePort) + Self.pair(port)
        let body = ports + Self.pair(8 + payload.count) + [0, 0] + payload
        tracker.observe(rawIP: Self.ip(17, body, from: inbound ? remote : Self.device, to: inbound ? Self.device : remote),
                        direction: inbound ? .inbound : .outbound, at: Self.start + seconds)
    }

    private func dns(_ name: String, _ addresses: [[UInt8]] = [site]) {
        var bytes: [UInt8] = [0, 1, 0x81, 0x80, 0, 1] + Self.pair(addresses.count) + [0, 0, 0, 0]
        for label in name.split(separator: ".") { bytes += [UInt8(label.utf8.count)] + Array(label.utf8) }
        bytes += [0, 0, 1, 0, 1]
        for address in addresses { bytes += [0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4] + address }
        udp(bytes, remote: [8, 8, 8, 8], port: 53, inbound: true)
    }

    /// A TLS 1.3 shaped ClientHello; `before` pads with an unknown extension ahead of the name, like a large key share.
    private func hello(_ host: String?, before: Int = 0, after: Int = 0) -> [UInt8] {
        var extensions: [UInt8] = []
        if before > 0 { extensions += [0x0A, 0x0A] + Self.pair(before) + [UInt8](repeating: 0, count: before) }
        if let name = host.map({ Array($0.utf8) }) {
            extensions += [0, 0] + Self.pair(name.count + 5) + Self.pair(name.count + 3) + [0] + Self.pair(name.count) + name
        }
        if after > 0 { extensions += [0x0A, 0x0A] + Self.pair(after) + [UInt8](repeating: 0, count: after) }
        let body = [3, 3] + [UInt8](repeating: 7, count: 32) + [0, 0, 2, 0x13, 0x01, 1, 0] + Self.pair(extensions.count) + extensions
        return [0x16, 3, 1] + Self.pair(body.count + 4) + [1, 0] + Self.pair(body.count) + body
    }

    private func sites() -> [SiteEntry] { tracker.snapshot(now: Self.start).sites }
    private func only() throws -> SiteEntry {
        let all = sites()
        try #require(all.count == 1)
        return all[0]
    }

    // MARK: - Names

    /// Counted once it carries data, so probes and hosts that never answer are left out.
    @Test func anUnnamedConnectionIsOneAddress() throws {
        tcp(Self.syn, seq: 100)
        tcp(Self.syn, seq: 100, at: 1)   // sent again
        tcp(Self.syn | Self.ack, inbound: true)
        #expect(sites().isEmpty && !tracker.isDirty)
        tcp(Self.syn, to: [203, 0, 113, 99])
        tcp(Self.rst, to: [203, 0, 113, 99], inbound: true)
        tcp(Self.ack, [1], inbound: true)
        let entry = try only()
        #expect(entry.key == "203.0.113.10" && entry.nameSource == .address(names: []))
        #expect(entry.connections == 1 && entry.ports == [443] && entry.bytesOut == 80)
    }

    @Test func clientHelloInOneSegmentNamesTheFlowBySNI() throws {
        dns("other.example")
        tcp(Self.syn, seq: 100)
        tcp(Self.ack, seq: 101, hello("API.example.com"))
        let entry = try only()
        #expect(entry.key == "api.example.com" && entry.nameSource == .sni)
        #expect(entry.addresses == ["203.0.113.10"] && entry.connections == 1 && entry.dnsNamedConnections == 0)
    }

    /// The sequence number wraps between the segments.
    @Test func clientHelloSplitAcrossTwoSegmentsIsReassembled() throws {
        let bytes = hello("api.example.com", before: 1_420, after: 40)
        tcp(Self.syn, seq: .max - 100)
        tcp(Self.ack, seq: .max - 99, Array(bytes.prefix(1_460)))
        #expect(try only().nameSource == .address(names: []))
        tcp(Self.ack, seq: .max - 99, Array(bytes.prefix(1_460)))   // sent again
        tcp(Self.ack, seq: 1_360, Array(bytes.dropFirst(1_460)))
        #expect(try only().key == "api.example.com")
    }

    @Test func aMissingSegmentFallsBackToDNS() throws {
        dns("a.example")
        let bytes = hello("api.example.com", before: 1_420)
        tcp(Self.syn, seq: 100)
        tcp(Self.ack, seq: 1_561, Array(bytes.dropFirst(1_460)))
        tcp(Self.ack, seq: 101, Array(bytes.prefix(1_460)))
        let entry = try only()
        #expect(entry.key == "a.example" && entry.nameSource == .dns && entry.dnsNamedConnections == 1)
    }

    @Test func otherProtocolsAndHellosWithoutANameStayAddresses() throws {
        tcp(Self.syn, seq: 1, port: 80)
        tcp(Self.ack, seq: 2, Array("GET / HTTP/1.1\r\n\r\n".utf8), port: 80)
        tcp(Self.ack, seq: 20, hello("late.example"), port: 80)   // only the first bytes can be a ClientHello
        tcp(Self.syn, seq: 1, from: 50_001)
        tcp(Self.ack, seq: 2, hello(nil), from: 50_001)
        let entry = try only()
        #expect(entry.nameSource == .address(names: []) && entry.connections == 2 && entry.ports == [80, 443])
    }

    @Test func aHelloPastTheBufferLimitGivesUp() throws {
        tcp(Self.syn, seq: 0)
        let bytes = hello("far.example", before: 5_000)
        var seq = 1
        while seq <= bytes.count {
            tcp(Self.ack, seq: UInt32(seq), Array(bytes.dropFirst(seq - 1).prefix(1_460)))
            seq += 1_460
        }
        #expect(try only().key == "203.0.113.10")
    }

    @Test func fullHelloTableFallsBackAndFreesPlaces() {
        let small = SiteTracker(captureStart: Self.start, limits: SiteLimits(maxPendingHellos: 1))
        let bytes = hello("api.example.com")
        for port in [1, 2] {
            tcp(Self.syn, seq: 0, from: port, in: small)
            tcp(Self.ack, seq: 1, Array(bytes.prefix(20)), from: port, in: small)
        }
        for port in [1, 2] { tcp(Self.ack, seq: 21, Array(bytes.dropFirst(20)), from: port, in: small) }
        #expect(small.snapshot(now: Self.start).sites.map(\.key) == ["203.0.113.10", "api.example.com"])
        tcp(Self.syn, seq: 0, from: 3, in: small)
        tcp(Self.ack, seq: 1, bytes, from: 3, in: small)
        #expect(small.snapshot(now: Self.start).sites.last?.connections == 2)
    }

    @Test func twoNamesForOneAddressKeepTheAddressWithCandidates() throws {
        for name in ["b.example", "a.example", "b.example", "c.example", "d.example", "e.example"] { dns(name) }
        tcp(Self.syn)
        tcp(Self.ack, [1], inbound: true)
        #expect(try only().nameSource == .address(names: ["b.example", "a.example", "c.example", "d.example"]))
    }

    @Test func aHandshakeNameAndAnotherDNSNameStaySeparate() {
        dns("cdn.example")
        tcp(Self.syn, seq: 0)
        tcp(Self.ack, seq: 1, hello("api.example.com"))
        tcp(Self.syn, seq: 0, port: 80, from: 50_001)
        tcp(Self.ack, seq: 1, [1], port: 80, from: 50_001)
        #expect(sites().map(\.key) == ["api.example.com", "cdn.example"])
    }

    @Test func theSameHostFromBothSourcesIsOneSite() throws {
        dns("api.example.com")
        tcp(Self.syn, seq: 0)
        tcp(Self.ack, seq: 1, hello("api.example.com"))
        tcp(Self.syn, seq: 0, port: 80, from: 50_001)
        tcp(Self.ack, seq: 1, [1], port: 80, from: 50_001)
        let entry = try only()
        #expect(entry.nameSource == .sni && entry.connections == 2 && entry.dnsNamedConnections == 1)
    }

    // MARK: - What counts

    @Test func quicIsNamedFromDNSAndCountedOnceAnswered() throws {
        dns("video.example")
        udp([1], remote: Self.site, port: 443)
        #expect(sites().isEmpty)
        udp([1, 2], remote: Self.site, port: 443, inbound: true)
        udp([1], remote: Self.site, port: 443)
        let entry = try only()
        #expect(entry.key == "video.example" && entry.nameSource == .dns && entry.connections == 1)
        #expect(entry.bytesOut == 58 && entry.bytesIn == 30)
    }

    @Test func dnsMulticastAndOtherUDPAreNotSites() {
        udp([1], remote: [8, 8, 8, 8], port: 53)
        tcp(Self.syn, to: [8, 8, 8, 8], port: 53)
        udp([1], remote: [224, 0, 0, 251], port: 5353)
        udp([1], remote: [239, 255, 255, 250], port: 443)
        udp([1], remote: [239, 255, 255, 250], port: 443, inbound: true)
        udp([1], remote: Self.site, port: 3478)
        #expect(sites().isEmpty && !tracker.isDirty)
    }

    @Test func malformedPacketsAreIgnored() {
        for data in [Data(), Data([0x45]), Data(repeating: 0x45, count: 28), Data(repeating: 0x60, count: 60), Data(repeating: 0xFF, count: 60)] {
            tracker.observe(rawIP: data, direction: .outbound, at: Self.start)
        }
        var fragment = Self.ip(6, [UInt8](repeating: 0x50, count: 20), from: Self.device, to: Self.site)
        fragment[7] = 5
        tracker.observe(rawIP: fragment, direction: .outbound, at: Self.start)
        // Header lengths that are too short or point past the end, on an open connection that would otherwise count.
        tcp(Self.syn, seq: 0)
        let valid = Self.ip(6, Self.pair(50_000) + Self.pair(443) + [0, 0, 0, 1, 0, 0, 0, 0, 0x50, Self.ack, 0, 0, 0, 0, 0, 0, 1], from: Self.device, to: Self.site)
        for (at, value) in [(0, 0x44), (0, 0x4F), (32, 0x40), (32, 0x00), (32, 0xF0), (3, 30)] as [(Int, UInt8)] {
            var broken = valid
            broken[at] = value
            tracker.observe(rawIP: broken, direction: .outbound, at: Self.start)
        }
        #expect(sites().isEmpty)
        tracker.observe(rawIP: valid, direction: .outbound, at: Self.start)
        #expect(sites().count == 1)
    }

    @Test func aPacketInTheMiddleOfAnotherBufferIsRead() throws {
        tcp(Self.syn, seq: 0)
        let packet = Self.ip(6, Self.pair(50_000) + Self.pair(443) + [0, 0, 0, 1, 0, 0, 0, 0, 0x50, Self.ack, 0, 0, 0, 0, 0, 0] + hello("api.example.com"),
                             from: Self.device, to: Self.site)
        tracker.observe(rawIP: (Data(repeating: 9, count: 7) + packet).dropFirst(7), direction: .outbound, at: Self.start)
        #expect(try only().key == "api.example.com")
    }

    @Test func bytesPerDirectionMoveWithTheName() throws {
        let bytes = hello("api.example.com")
        tcp(Self.syn, seq: 0)
        tcp(Self.syn | Self.ack, inbound: true)
        tcp(Self.ack, seq: 1, bytes)
        tcp(Self.ack, [1, 2, 3], inbound: true, at: 9)
        let entry = try only()
        #expect(entry.bytesOut == Int64(80 + bytes.count) && entry.bytesIn == 83)
        #expect(entry.firstSeen == Self.start && entry.lastSeen == Self.start + 9)
    }

    @Test func aReusedPortIsANewConnectionAndLateSegmentsAreNot() throws {
        func use(at seconds: Double) { tcp(Self.ack, [1], inbound: true, at: seconds) }
        tcp(Self.syn, seq: 0); use(at: 0)
        tcp(Self.finAck, seq: 1)
        tcp(Self.finAck, inbound: true)
        tcp(Self.ack, seq: 2, [1])
        #expect(try only().connections == 1)
        tcp(Self.syn, seq: 900, at: 5); use(at: 5)
        tcp(Self.rst, inbound: true, at: 5)
        tcp(Self.syn, seq: 1_900, at: 6); use(at: 6)
        tcp(Self.syn, seq: 2_900, at: 7); use(at: 7)   // the old one never closed
        let entry = try only()
        #expect(entry.connections == 4 && entry.recentStarts.count == 4)
    }

    // MARK: - Limits

    @Test func recentStartsAreBounded() throws {
        for number in 0..<33 {
            tcp(Self.syn, from: 1_000 + number, at: Double(number))
            tcp(Self.rst, [1], from: 1_000 + number, inbound: true, at: Double(number))
        }
        let entry = try only()
        #expect(entry.connections == 33 && entry.recentStarts.count == 32 && entry.recentStarts.first == Self.start + 1)
    }

    @Test func fullFlowTableMakesRoomFromIdleFlows() {
        let small = SiteTracker(captureStart: Self.start, limits: SiteLimits(maxFlows: 1))
        func connections() -> [Int] { small.snapshot(now: Self.start).sites.map(\.connections) }
        func connect(_ port: Int, at seconds: Double) {
            tcp(Self.syn, from: port, at: seconds, in: small)
            tcp(Self.ack, [1], from: port, inbound: true, at: seconds, in: small)
        }
        tcp(Self.syn, from: 1, in: small)
        connect(2, at: 5)
        #expect(small.snapshot(now: Self.start).droppedFlows == 1 && connections().isEmpty)
        connect(3, at: 20)    // the first never carried data
        connect(4, at: 100)   // the third is still in use
        #expect(connections() == [1])
        connect(5, at: 200)
        #expect(connections() == [2] && small.snapshot(now: Self.start).droppedFlows == 2)
    }

    @Test func fullSiteTableIsReported() {
        let small = SiteTracker(captureStart: Self.start, limits: SiteLimits(maxSites: 1))
        tcp(Self.syn, in: small)
        tcp(Self.rst, [1], inbound: true, in: small)
        #expect(!small.snapshot(now: Self.start).sitesTruncated)
        tcp(Self.syn, to: [203, 0, 113, 11], in: small)
        tcp(Self.ack, [1], to: [203, 0, 113, 11], inbound: true, in: small)
        let snapshot = small.snapshot(now: Self.start)
        #expect(snapshot.sitesTruncated && snapshot.sites.map(\.key) == ["203.0.113.10"])
    }

    @Test func snapshotClearsDirtyAndRoundTripsThroughJSON() throws {
        dns("a.example"); dns("b.example")
        tcp(Self.syn)
        tcp(Self.ack, [1], inbound: true)
        #expect(tracker.isDirty)
        let snapshot = tracker.snapshot(now: Self.start + 2)
        #expect(!tracker.isDirty)
        #expect(try JSONDecoder().decode(SiteSnapshot.self, from: JSONEncoder().encode(snapshot)) == snapshot)
    }

    // MARK: - Measured connections

    private func note(_ kind: ConnectionEvent.Kind, roundTrip: Int? = nil, from devicePort: UInt16 = 50_000) -> String? {
        tracker.note(ConnectionEvent(kind: kind, address: "203.0.113.10", port: 443, devicePort: devicePort, startedAt: Self.start, roundTrip: roundTrip))
    }

    @Test func aRoundTripFollowsItsConnectionToTheSite() throws {
        tcp(Self.syn, seq: 99)
        #expect(note(.opened, roundTrip: 38) == nil)
        tcp(Self.ack, seq: 100, hello("a.example"))
        #expect(try only().roundTrips == [38])
        _ = note(.opened, roundTrip: 40)
        #expect(try only().roundTrips == [38, 40])
        #expect(note(.reset) == "a.example")
        #expect(try only().failedConnections == 1 && only().measuredConnections == 2)
    }

    @Test func aResetReportedAfterItsPacketStillFindsTheSite() throws {
        tcp(Self.syn, seq: 99)
        tcp(Self.ack, seq: 100, hello("a.example"))
        tcp(Self.rst, inbound: true)
        #expect(note(.reset) == "a.example")
        #expect(try only().failedConnections == 1)
    }

    @Test func aRefusedConnectionCountsForItsDNSNameOnlyWhenListed() throws {
        dns("a.example")
        #expect(note(.refused, from: 50_001) == "a.example")
        #expect(sites().isEmpty)
        tcp(Self.syn, seq: 99)
        tcp(Self.ack, seq: 100, hello("a.example"))
        _ = note(.noAnswer, from: 50_002)
        #expect(try only().failedConnections == 1)
    }
}
