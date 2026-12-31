// PacketTunnel/SiteTracker.swift
// Shared into the mDNSShark target (pbxproj exception set) so it is unit-tested.
import Foundation

struct SiteLimits: Equatable {
    var maxSites = 500
    var maxFlows = 2_000
    /// Addresses whose DNS names are remembered.
    var maxAddresses = 2_000
    var maxPendingHellos = 64
    var maxHelloBytes = 4_096
    var recentStarts = 32
    /// Seconds without a packet after which a flow gives up its place when the table is full.
    var flowIdle: TimeInterval = 120
    /// The same for a flow that never carried data, such as a scan of addresses without a device.
    var unusedFlowIdle: TimeInterval = 10

    static let standard = SiteLimits()
}

/// Lists the sites a capture contacts, from raw IPv4 packets. A connection is named by its TLS ClientHello,
/// else by the one name DNS gave its address, else by the address. Used on one queue only.
final class SiteTracker {
    struct FlowKey: Hashable {
        let isTCP: Bool
        let devicePort: UInt16
        let address: UInt32
        let port: UInt16
    }

    private struct Packet {
        let key: FlowKey
        /// TCP only.
        let flags: UInt8
        let seq: UInt32
        let payload: Range<Int>
    }

    private struct Flow {
        let key: FlowKey
        let start: Date
        /// What DNS said about the address when the connection started.
        let names: [String]
        let firstSeq: UInt32
        var lastSeen: Date
        var bytesOut: Int64 = 0
        var bytesIn: Int64 = 0
        var hello = Data()
        /// The name is final and the counts so far are in the site table.
        var isSettled = false
        /// The settled flow's entry; nil when the site table was full.
        var site: String?
        /// TCP: carried data either way. QUIC: answered, because TLS Inspection blocks QUIC and apps then use TCP.
        /// Only used flows are listed, so port probes and hosts that never answer are left out.
        var isUsed = false
        var hasDeviceFIN = false
        var hasRemoteFIN = false
        /// From iOS, kept here until the site is known.
        var roundTrip: Int?
        var wasReset = false
    }

    private struct SiteTable {
        var entries: [String: SiteEntry] = [:]
        var isTruncated = false

        /// Adds a flow as one connection and returns its entry's key.
        mutating func add(_ flow: Flow, sni: String?, limits: SiteLimits) -> String? {
            let address = SiteTracker.text(flow.key.address)
            let key: String
            let source: SiteEntry.NameSource
            if let sni {
                (key, source) = (sni, .sni)
            } else if flow.names.count == 1 {
                (key, source) = (flow.names[0], .dns)
            } else {
                (key, source) = (address, .address(names: flow.names))
            }
            guard entries[key] != nil || entries.count < limits.maxSites else {
                isTruncated = true
                return nil
            }
            var entry = entries[key] ?? SiteEntry(key: key, nameSource: source, addresses: [], ports: [], firstSeen: flow.start, lastSeen: flow.lastSeen)
            // A handshake is the stronger source, so it stays once seen.
            if entry.nameSource != .sni { entry.nameSource = source }
            if !entry.addresses.contains(address), entry.addresses.count < SiteEntry.maxAddresses { entry.addresses.append(address) }
            if !entry.ports.contains(flow.key.port), entry.ports.count < SiteEntry.maxPorts { entry.ports.append(flow.key.port) }
            entry.connections += 1
            if source == .dns { entry.dnsNamedConnections += 1 }
            entry.bytesOut += flow.bytesOut
            entry.bytesIn += flow.bytesIn
            entry.firstSeen = min(entry.firstSeen, flow.start)
            entry.lastSeen = max(entry.lastSeen, flow.lastSeen)
            entry.recentStarts = Array((entry.recentStarts + [flow.start]).suffix(limits.recentStarts))
            if let roundTrip = flow.roundTrip { entry.add(roundTrip: roundTrip) }
            if flow.wasReset { entry.failedConnections = (entry.failedConnections ?? 0) + 1 }
            entries[key] = entry
            return key
        }
    }

    private static let fin: UInt8 = 0x01, syn: UInt8 = 0x02, rst: UInt8 = 0x04, ack: UInt8 = 0x10
    /// SiteEntry.NameSource.address carries at most this many.
    private static let maxNames = 4
    private static let maxEnded = 256

    private let captureStart: Date
    private let limits: SiteLimits
    private var table = SiteTable()
    private var flows: [FlowKey: Flow] = [:]
    /// The sites of connections that just ended, because iOS reports a reset after the packet that carries it.
    private var endedSites: [FlowKey: String] = [:]
    private var endedKeys: [FlowKey] = []   // oldest first
    private var pendingHellos = 0
    private var names: [UInt32: [String]] = [:]
    private var namedAddresses: [UInt32] = []   // oldest first
    private var droppedFlows = 0
    private var lastSweep = Date.distantPast
    private(set) var isDirty = false

    init(captureStart: Date, limits: SiteLimits = .standard) {
        self.captureStart = captureStart
        self.limits = limits
    }

    func observe(rawIP: Data, direction: PacketDirection, at now: Date) {
        guard let packet = Self.parse(rawIP, direction: direction) else { return }
        if packet.key.port == 53 {
            if !packet.key.isTCP, direction == .inbound { learnNames(rawIP, payload: packet.payload) }
        } else if packet.key.address >> 28 < 0xE {   // not multicast, reserved or broadcast
            if packet.key.isTCP {
                observeTCP(packet, rawIP: rawIP, direction: direction, now: now)
            } else if packet.key.port == 443 {
                observeQUIC(packet, bytes: rawIP.count, direction: direction, now: now)
            }
        }
    }

    /// The state so far. Connections still waiting for their name are listed under what DNS says.
    func snapshot(now: Date) -> SiteSnapshot {
        isDirty = false
        var table = table
        for flow in flows.values where !flow.isSettled && flow.isUsed {
            _ = table.add(flow, sni: nil, limits: limits)
        }
        return SiteSnapshot(captureStart: captureStart, writtenAt: now, sites: table.entries.values.sorted { $0.key < $1.key },
                            droppedFlows: droppedFlows, sitesTruncated: table.isTruncated)
    }

    /// Adds what iOS measured on a connection to its site, and returns the connection's name when there is exactly one.
    func note(_ event: ConnectionEvent) -> String? {
        let address = Self.address(event.address)
        let key = FlowKey(isTCP: true, devicePort: event.devicePort, address: address, port: event.port)
        let known = names[address] ?? []
        let name = known.count == 1 ? known[0] : nil
        switch event.kind {
        case .opened:
            guard let roundTrip = event.roundTrip else { break }
            if flows[key]?.isSettled == false { flows[key]?.roundTrip = roundTrip }
            if let site = site(of: key) { table.entries[site]?.add(roundTrip: roundTrip) }
            isDirty = true
        case .reset:
            if flows[key]?.isSettled == false { flows[key]?.wasReset = true }
            guard let site = site(of: key) else { break }
            countFailure(site)
            return site
        case .refused, .noAnswer:
            // It carried no data, so no site lists the connection itself.
            if let name { countFailure(name) }
        case .finished: break
        }
        return name
    }

    private func site(of key: FlowKey) -> String? {
        if let flow = flows[key] { return flow.site }
        return endedSites[key]
    }

    private func remember(_ flow: Flow) {
        guard let site = flow.site else { return }
        if endedSites.updateValue(site, forKey: flow.key) == nil { endedKeys.append(flow.key) }
        if endedKeys.count > Self.maxEnded { endedSites[endedKeys.removeFirst()] = nil }
    }

    private func countFailure(_ site: String) {
        guard let entry = table.entries[site] else { return }
        table.entries[site]?.failedConnections = (entry.failedConnections ?? 0) + 1
        isDirty = true
    }

    // MARK: - Connections

    private func observeTCP(_ packet: Packet, rawIP: Data, direction: PacketDirection, now: Date) {
        let isStart = direction == .outbound && packet.flags & (Self.syn | Self.ack) == Self.syn
        if isStart, let old = flows[packet.key], old.firstSeq != packet.seq &+ 1 { close(old) }   // the port is used again
        if isStart, flows[packet.key] == nil {
            open(Flow(key: packet.key, start: now, names: names[packet.key.address] ?? [], firstSeq: packet.seq &+ 1, lastSeen: now),
                 bytes: rawIP.count, now: now)
            return
        }
        // Taken out of the table while it changes, so its buffer is not copied for every segment.
        guard var flow = flows.removeValue(forKey: packet.key) else { return }
        if !packet.payload.isEmpty { flow.isUsed = true }
        count(rawIP.count, direction, now, in: &flow)
        if !flow.isSettled, !packet.payload.isEmpty {
            // A TLS server never speaks before the ClientHello.
            if direction == .inbound { settle(&flow, sni: nil) } else { readHello(packet, rawIP: rawIP, flow: &flow) }
        }
        if packet.flags & Self.fin != 0 {
            if direction == .outbound { flow.hasDeviceFIN = true } else { flow.hasRemoteFIN = true }
        }
        if packet.flags & Self.rst != 0 || (flow.hasDeviceFIN && flow.hasRemoteFIN) {
            settle(&flow, sni: nil)
            remember(flow)
        } else {
            flows[packet.key] = flow
        }
    }

    /// QUIC hides its host name, so DNS names it.
    private func observeQUIC(_ packet: Packet, bytes: Int, direction: PacketDirection, now: Date) {
        guard var flow = flows[packet.key] else {
            guard direction == .outbound else { return }
            open(Flow(key: packet.key, start: now, names: names[packet.key.address] ?? [], firstSeq: 0, lastSeen: now), bytes: bytes, now: now)
            return
        }
        if direction == .inbound { flow.isUsed = true }
        count(bytes, direction, now, in: &flow)
        if flow.isUsed { settle(&flow, sni: nil) }
        flows[packet.key] = flow
    }

    private func open(_ flow: Flow, bytes: Int, now: Date) {
        var flow = flow
        count(bytes, .outbound, now, in: &flow)
        if flows.count >= limits.maxFlows { dropIdleFlows(now: now) }
        if flows.count < limits.maxFlows {
            flows[flow.key] = flow
        } else {
            droppedFlows += 1
        }
    }

    private func count(_ bytes: Int, _ direction: PacketDirection, _ now: Date, in flow: inout Flow) {
        if flow.isUsed { isDirty = true }
        flow.lastSeen = now
        guard flow.isSettled else {
            if direction == .outbound { flow.bytesOut += Int64(bytes) } else { flow.bytesIn += Int64(bytes) }
            return
        }
        guard let site = flow.site else { return }
        if direction == .outbound { table.entries[site]?.bytesOut += Int64(bytes) } else { table.entries[site]?.bytesIn += Int64(bytes) }
        table.entries[site]?.lastSeen = now
    }

    private func settle(_ flow: inout Flow, sni: String?) {
        guard !flow.isSettled else { return }
        if !flow.hello.isEmpty { pendingHellos -= 1 }
        flow.hello = Data()
        if flow.isUsed { flow.site = table.add(flow, sni: sni, limits: limits) }
        flow.isSettled = true
    }

    private func close(_ flow: Flow) {
        var flow = flow
        settle(&flow, sni: nil)
        flows[flow.key] = nil
    }

    /// Looked for at most once a second, so a full table does not cost a pass per new connection.
    private func dropIdleFlows(now: Date) {
        guard now.timeIntervalSince(lastSweep) >= 1 else { return }
        lastSweep = now
        for flow in flows.values where now.timeIntervalSince(flow.lastSeen) > (flow.isUsed ? limits.flowIdle : limits.unusedFlowIdle) { close(flow) }
    }

    // MARK: - Names

    /// Collects the start of the device's data, in order, until the host name is in it.
    private func readHello(_ packet: Packet, rawIP: Data, flow: inout Flow) {
        let expected = flow.firstSeq &+ UInt32(flow.hello.count)
        let ahead = Int32(bitPattern: packet.seq &- expected)
        guard ahead <= 0 else { return settle(&flow, sni: nil) }   // a segment is missing
        let base = rawIP.startIndex
        let new = rawIP[(base + packet.payload.lowerBound)..<(base + packet.payload.upperBound)].dropFirst(-Int(ahead))
        guard !new.isEmpty else { return }   // sent again
        if flow.hello.isEmpty {
            guard new.first == 0x16, pendingHellos < limits.maxPendingHellos else { return settle(&flow, sni: nil) }
            pendingHellos += 1
        }
        flow.hello.append(new.prefix(limits.maxHelloBytes - flow.hello.count))
        if let name = parseSNI(from: flow.hello), !name.isEmpty {
            settle(&flow, sni: name.lowercased())
        } else if flow.hello.count >= limits.maxHelloBytes || Self.isWholeRecord(flow.hello) {
            settle(&flow, sni: nil)
        }
    }

    private static func isWholeRecord(_ hello: Data) -> Bool {
        hello.count >= 5 && hello.count >= 5 + (Int(hello[3]) << 8 | Int(hello[4]))
    }

    private func learnNames(_ rawIP: Data, payload: Range<Int>) {
        guard let answer = DNSResponseParser.aRecords([UInt8](rawIP.dropFirst(payload.lowerBound).prefix(payload.count))) else { return }
        for ip in answer.ips {
            let address = Self.address(ip)
            var known = names[address] ?? []
            guard !known.contains(answer.hostname), known.count < Self.maxNames else { continue }
            if known.isEmpty {
                if namedAddresses.count >= limits.maxAddresses { names[namedAddresses.removeFirst()] = nil }
                namedAddresses.append(address)
            }
            known.append(answer.hostname)
            names[address] = known
        }
    }

    // MARK: - Parsing

    fileprivate static func text(_ address: UInt32) -> String {
        "\(address >> 24).\(address >> 16 & 0xFF).\(address >> 8 & 0xFF).\(address & 0xFF)"
    }

    private static func address(_ text: String) -> UInt32 {
        text.split(separator: ".").reduce(UInt32(0)) { $0 << 8 | (UInt32($1) ?? 0) }
    }

    /// The TCP or UDP header of an IPv4 packet; nil for anything else and for later fragments, which have no ports.
    private static func parse(_ rawIP: Data, direction: PacketDirection) -> Packet? {
        rawIP.withUnsafeBytes { bytes -> Packet? in
            func word(_ at: Int) -> UInt16 { UInt16(bytes[at]) << 8 | UInt16(bytes[at + 1]) }
            func long(_ at: Int) -> UInt32 { UInt32(word(at)) << 16 | UInt32(word(at + 2)) }
            guard bytes.count >= 28, bytes[0] >> 4 == 4 else { return nil }
            let ip = Int(bytes[0] & 0x0F) * 4
            let isTCP = bytes[9] == 6
            guard ip >= 20, isTCP || bytes[9] == 17, word(6) & 0x1FFF == 0 else { return nil }
            let end = min(Int(word(2)), bytes.count)
            guard end >= ip + (isTCP ? 20 : 8) else { return nil }
            let header = isTCP ? Int(bytes[ip + 12] >> 4) * 4 : 8
            guard header >= (isTCP ? 20 : 8), ip + header <= end else { return nil }
            let isOut = direction == .outbound
            let key = FlowKey(isTCP: isTCP, devicePort: word(isOut ? ip : ip + 2), address: long(isOut ? 16 : 12), port: word(isOut ? ip + 2 : ip))
            return Packet(key: key, flags: isTCP ? bytes[ip + 13] : 0, seq: isTCP ? long(ip + 4) : 0, payload: (ip + header)..<end)
        }
    }
}
