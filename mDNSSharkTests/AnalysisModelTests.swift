// mDNSSharkTests/AnalysisModelTests.swift
import Foundation
import Testing
@testable import mDNSShark

private let start = Date(timeIntervalSince1970: 1_700_000_000)

private func packet(_ seconds: TimeInterval, _ length: Int, _ direction: PacketDirection = .inbound, remote: String = "203.0.113.5", port: Int = 443,
                    source: PacketModel.CaptureSource = .tunnel) -> PacketModel {
    let isOut = direction == .outbound
    return PacketModel(frameNumber: 1, timestamp: start + seconds, sourceIP: isOut ? "100.64.0.1" : remote, destinationIP: isOut ? remote : "100.64.0.1",
                       sourcePort: isOut ? 50_000 : port, destinationPort: isOut ? port : 50_000, protocolName: "HTTPS", length: length, info: "",
                       hexDump: "", direction: direction, captureSource: source)
}

@Suite("Traffic over time")
struct CaptureTimelineTests {
    @Test func bytesFallInTheirSecondByDirection() {
        var line = CaptureTimeline()
        for item in [packet(0, 10), packet(0.9, 5, .outbound), packet(2.1, 100)] { line.add(item) }
        #expect(line.buckets == [.init(received: 10, sent: 5), .init(), .init(received: 100, sent: 0)])
        #expect(line.peakBytesPerSecond == 100 && line.bucketSeconds == 1)
        #expect(abs(line.duration - 2.1) < 0.001 && line.date(ofBucket: 2) == start + 2)
    }

    @Test("a long capture keeps every byte in at most 64 steps, and the peak stays per second")
    func growthKeepsTotals() {
        var line = CaptureTimeline()
        for second in 0..<1000 { line.add(packet(Double(second), second == 500 ? 700 : 3)) }
        #expect(line.buckets.count <= CaptureTimeline.maxBuckets && line.bucketSeconds == 16)
        #expect(line.buckets.reduce(0) { $0 + $1.received } == 999 * 3 + 700)
        #expect(line.peakBytesPerSecond == 700)
        #expect(line.buckets[500 / 16].received == 15 * 3 + 700)
    }

    @Test func aPacketFromBeforeTheStartCountsAtTheStart() {
        var line = CaptureTimeline()
        line.add(packet(5, 10))
        line.add(packet(4, 20))
        #expect(line.buckets == [.init(received: 30, sent: 0)] && line.duration == 0)
    }
}

@MainActor
@Suite("Protocol and port totals")
struct AnalysisTotalsTests {
    @Test func portsCountBothDirectionsAndDistinctAddresses() {
        let vm = AnalysisViewModel()
        vm.ingest(packets: [packet(0, 10, .outbound), packet(1, 90), packet(2, 5, .outbound, remote: "203.0.113.6"),
                            packet(3, 200, .outbound, port: 80)])
        #expect(vm.ports.map(\.port) == [80, 443])
        #expect(vm.ports[1].bytes == 105 && vm.ports[1].addresses == ["203.0.113.5", "203.0.113.6"])
        #expect(vm.protocols == [.init(name: "HTTPS", packets: 4, bytes: 305)])
        #expect(vm.averageBytesPerSecond.map { abs($0 - 305.0 / 3) < 0.01 } == true)
    }

    @Test("a port the phone never sent to, and an mDNS announcement, are not contacted ports")
    func portsNeedAnOutboundPacket() {
        let vm = AnalysisViewModel()
        vm.ingest(packets: [packet(0, 10, port: 49_152), packet(1, 10, .outbound, port: 5353, source: .mdnsListener)])
        #expect(vm.ports.isEmpty)
    }

    @Test func aNewCaptureResetsEveryTotal() {
        let vm = AnalysisViewModel()
        vm.ingest(packets: [packet(0, 10, .outbound), packet(9, 10)])
        vm.ingest(packets: [packet(20, 7, .outbound, port: 80)])
        #expect(vm.ports.map(\.port) == [80] && vm.protocols.first?.bytes == 7)
        #expect(vm.timeline.start == start + 20 && vm.timeline.duration == 0 && vm.averageBytesPerSecond == nil)
        vm.ingest(packets: [])
        #expect(vm.ports.isEmpty && vm.protocols.isEmpty && vm.timeline == CaptureTimeline())
    }

    @Test("own scan packets lengthen the capture but add no bytes and no port")
    func ownScanOnlyExtendsTheTime() {
        let vm = AnalysisViewModel()
        let scan = ScanTrafficFilter(probes: [.init(ip: "192.168.1.5", port: 8080, at: start + 5)])
        vm.ingest(packets: [packet(0, 10, .outbound), packet(5, 60, .outbound, remote: "192.168.1.5", port: 8080)], ownScan: scan)
        #expect(vm.ownScanPackets == 1 && vm.ports.map(\.port) == [443])
        #expect(vm.timeline.duration == 5 && vm.timeline.buckets.last == .init())
    }
}

@Suite("DNS timing")
struct DNSTimingsTests {
    private func event(_ kind: DNSEvent.Kind, _ seconds: TimeInterval, id: Int = 1, name: String = "a.example", server: String = "192.0.2.1") -> DNSEvent {
        DNSEvent(kind: kind, id: id, clientPort: 5000, server: server, name: name, type: "A", at: start + seconds)
    }

    private func timings(_ events: [DNSEvent]) -> DNSTimings {
        var dns = DNSTimings()
        dns.add(events)
        return dns
    }

    private func isClose(_ a: TimeInterval?, _ b: TimeInterval) -> Bool { a.map { abs($0 - b) < 0.001 } ?? false }

    @Test func answersAreTimedPerServer() {
        let dns = timings([event(.query, 0), event(.query, 0, id: 2, server: "192.0.2.2"), event(.answer(code: 0), 0.02),
                           event(.answer(code: 0), 0.5, id: 2, server: "192.0.2.2"), event(.query, 1, id: 3), event(.answer(code: 0), 1.04, id: 3)])
        #expect(dns.queries == 3 && dns.failed == 0 && dns.unanswered(at: start + 60) == 0)
        #expect(isClose(dns.median, 0.04))
        #expect(dns.servers.map(\.address) == ["192.0.2.1", "192.0.2.2"] && dns.servers.map(\.queries) == [2, 1])
        #expect(isClose(dns.servers[0].median, 0.03))
        #expect(isClose(dns.slowest.first?.seconds, 0.5) && dns.slowest.count == 3)
    }

    @Test("a retry is one query, timed from the first try, and its second answer is ignored")
    func retry() {
        let dns = timings([event(.query, 0), event(.query, 1), event(.answer(code: 0), 1.2), event(.answer(code: 0), 1.3)])
        #expect(dns.queries == 1 && dns.slowest.count == 1)
        #expect(isClose(dns.median, 1.2))
    }

    @Test func failuresAreCountedByNameAndCode() {
        let dns = timings([event(.query, 0), event(.answer(code: 3), 0.1), event(.query, 1, name: "A.example"), event(.answer(code: 3), 1.1, name: ""),
                           event(.query, 2, name: "b.example"), event(.answer(code: 2), 2.1, name: "b.example")])
        #expect(dns.failed == 3)
        #expect(dns.failures == [.init(name: "a.example", code: "NXDOMAIN", count: 2), .init(name: "b.example", code: "SERVFAIL", count: 1)])
    }

    @Test("a query is unanswered only after five seconds; a late answer still counts")
    func unanswered() {
        var dns = timings([event(.query, 0)])
        #expect(dns.unanswered() == 0 && dns.unanswered(at: start + 4.9) == 0 && dns.unanswered(at: start + 5) == 1)
        dns.add(event(.answer(code: 0), 8))
        #expect(dns.unanswered(at: start + 60) == 0)
        #expect(isClose(dns.median, 8))
    }

    @Test func anIDUsedForAnotherNameLeavesTheFirstUnanswered() {
        let dns = timings([event(.query, 0), event(.query, 1, name: "b.example"), event(.answer(code: 0), 1.1), event(.answer(code: 0), 1.2, name: "b.example")])
        #expect(dns.queries == 2 && dns.unanswered(at: start + 60) == 1 && dns.slowest.map(\.name) == ["b.example"])
    }

    @Test func anAnswerOfTheTunnelItselfIsNoServerQuery() {
        let dns = timings([event(.query, 0), event(.localAnswer, 0.001)])
        #expect(dns.queries == 0 && dns.servers.isEmpty && dns.median == nil && dns.failed == 0 && dns.unanswered(at: start + 60) == 0)
    }

    @Test func theSlowestListIsShortAndSorted() {
        let dns = timings((1...50).flatMap { [event(.query, Double($0), id: $0), event(.answer(code: 0), Double($0) + Double($0) / 100, id: $0)] })
        #expect(dns.slowest.count == DNSTimings.maxSlowest && isClose(dns.slowest.first?.seconds, 0.5) && isClose(dns.slowest.last?.seconds, 0.31))
    }

    /// An IPv4 UDP packet holding one DNS message for a.example, type A.
    private func dnsPacket(response: Bool, code: UInt8 = 0, reconstructed: Bool = false, name: String = "DNS") -> PacketModel {
        let message: [UInt8] = [0x12, 0x34, response ? 0x81 : 0x01, code, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0x61, 7] + Array("example".utf8) + [0, 0, 1, 0, 1]
        let client: [UInt8] = [100, 64, 0, 1], server: [UInt8] = [192, 0, 2, 1], length = UInt8(28 + message.count)
        let ports: [UInt8] = response ? [0, 53, 0x13, 0x88] : [0x13, 0x88, 0, 53]
        let bytes = [0x45, 0, 0, length, 0, 0, 0, 0, 64, 17, 0, 0] + (response ? server + client : client + server) + ports + [0, length - 20, 0, 0] + message
        return PacketModel(frameNumber: 1, timestamp: start, sourceIP: response ? "192.0.2.1" : "100.64.0.1", destinationIP: response ? "100.64.0.1" : "192.0.2.1",
                           sourcePort: response ? 53 : 5000, destinationPort: response ? 5000 : 53, protocolName: name, length: bytes.count, info: "",
                           hexDump: bytes.map { String(format: "%02x", $0) }.joined(separator: " "), direction: response ? .inbound : .outbound,
                           isReconstructed: reconstructed)
    }

    @Test func eventsAreReadFromPackets() {
        let query = DNSEvent(dnsPacket(response: false))
        #expect(query == DNSEvent(kind: .query, id: 0x1234, clientPort: 5000, server: "192.0.2.1", name: "a.example", type: "A", at: start))
        let answer = DNSEvent(dnsPacket(response: true, code: 3))
        #expect(answer?.kind == .answer(code: 3) && answer?.id == 0x1234 && answer?.clientPort == 5000 && answer?.server == "192.0.2.1")
        #expect(DNSEvent(dnsPacket(response: true, code: 3, reconstructed: true))?.kind == .localAnswer)
        #expect(DNSEvent(dnsPacket(response: false, name: "mDNS")) == nil)
    }
}

@Suite("Site insights")
struct SiteInsightsTests {
    private func site(_ key: String, _ address: String, ports: [UInt16] = [443], bytes: Int64 = 0, starts: [Date] = []) -> SiteEntry {
        SiteEntry(key: key, nameSource: .sni, addresses: [address], ports: ports, bytesIn: bytes, firstSeen: start, lastSeen: start, recentStarts: starts)
    }

    @Test func mostDataLeavesOutEmptySites() {
        let sites = [site("a", "203.0.113.1", bytes: 5), site("b", "203.0.113.2"), site("c", "203.0.113.3", bytes: 9)]
        #expect(SiteInsights.mostData(sites).map(\.key) == ["c", "a"] && SiteInsights.mostData(sites, limit: 1).map(\.key) == ["c"])
    }

    @Test func port80LeavesOutTheLocalNetwork() {
        let sites = [site("web", "203.0.113.1", ports: [80, 443]), site("router", "192.168.1.1", ports: [80]), site("tls", "203.0.113.2")]
        #expect(SiteInsights.onPort80(sites).map(\.key) == ["web"])
    }

    @Test func onlySteadySitesRepeat() {
        let steady = (0..<6).map { start + Double($0) * 60 }
        let found = SiteInsights.repeating([site("timer", "203.0.113.1", starts: steady), site("once", "203.0.113.2", starts: [start])])
        #expect(found.map(\.site.key) == ["timer"] && found.first?.period == 60)
    }
}

@MainActor
@Suite("Analysis page texts")
struct AnalysisTextTests {
    @Test func durationsAndAnswerTimes() {
        #expect([0.4, 59, 1500, 3725].map(AnalysisText.duration) == ["0 s", "59 s", "25 min 0 s", "1 h 2 min"])
        #expect([0.0004, 0.018, 0.9996, 1.24].map(AnalysisText.answerTime) == ["under 1 ms", "18 ms", "1.00 s", "1.24 s"])
    }

    @Test func aPortCountsSitesOrElseAddresses() {
        let port = AnalysisViewModel.PortTotal(port: 123, bytes: 456, addresses: ["203.0.113.1"])
        #expect(AnalysisText.port(123) == "123 NTP" && AnalysisText.port(5228) == "5228")
        #expect(AnalysisText.portDetail(port, sites: 0).hasPrefix("1 address · "))
        let two = AnalysisViewModel.PortTotal(port: 123, bytes: 456, addresses: ["203.0.113.1", "203.0.113.2"])
        #expect(AnalysisText.portDetail(two, sites: 0).hasPrefix("2 addresses · "))
        #expect(AnalysisText.spoken("123 NTP", "2 sites · 9 kB") == "123 NTP, 2 sites, 9 kB")
        #expect(AnalysisText.portDetail(port, sites: 2).hasPrefix("2 sites · "))
    }

    @Test func dnsRowsShowTheirNumbers() {
        #expect(AnalysisText.serverDetail(.init(address: "192.0.2.1", queries: 389, median: 0.014)) == "389 queries · 14 ms median")
        #expect(AnalysisText.serverDetail(.init(address: "192.0.2.1", queries: 1, median: nil)) == "1 query · no answer")
        #expect(AnalysisText.failureDetail(.init(name: "a.example", code: "NXDOMAIN", count: 5)) == "NXDOMAIN · 5 times")
        let lookup = DNSTimings.Lookup(name: "a.example", type: "A", server: "192.0.2.1", at: start, seconds: 0.94)
        #expect(AnalysisText.lookupDetail(lookup) == "A · 940 ms · \(SiteRowModel.time(start))")
    }

    @Test("the search a port row opens finds only packets of that port")
    func portSearch() {
        let web = packet(0, 10), found = PacketSearch.packets([web], matching: "port:443"), other = PacketSearch.packets([web], matching: "port:44")
        #expect(found.count == 1 && other.isEmpty)
    }

    @Test("the held step shows its own bytes; outside the capture the peak shows")
    func heldStep() {
        var line = CaptureTimeline()
        for item in [packet(0, 10), packet(1.5, 7, .outbound)] { line.add(item) }
        #expect(line.index(at: start + 1.2) == 1 && line.index(at: start - 0.1) == nil && line.index(at: start + 2) == nil && line.index(at: nil) == nil)
        #expect(line.text(at: start + 1.2).hasSuffix(", 1 s: 0 bytes received, 7 sent"))
        #expect(line.text(at: nil).hasPrefix("Peak "))
    }

    @Test func siteListsAreLatestFirst() {
        func site(_ key: String, _ seconds: TimeInterval, port: UInt16 = 443) -> SiteEntry {
            SiteEntry(key: key, nameSource: .sni, addresses: ["203.0.113.1"], ports: [port], firstSeen: start, lastSeen: start + seconds)
        }
        let snapshot = SiteSnapshot(captureStart: start, writtenAt: start, sites: [site("a", 1, port: 80), site("b", 9), site("c", 5, port: 80)],
                                    droppedFlows: 0, sitesTruncated: false)
        #expect(SiteList.all.sites(in: snapshot).map(\.key) == ["b", "c", "a"])
        #expect(SiteList.port80.sites(in: snapshot).map(\.key) == ["c", "a"])
        #expect(SiteList.repeating.sites(in: snapshot).isEmpty && SiteList.all.sites(in: nil).isEmpty)
    }
}
