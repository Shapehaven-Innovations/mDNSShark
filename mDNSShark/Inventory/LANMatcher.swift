import Foundation

/// What this scan's TCP probes found on one device. A port in no list failed in a way that says nothing about it.
struct LANProbeSnapshot: Codable, Equatable {
    var open: [Int]
    /// Ports that actively refused the connection, the only proof that a port is closed.
    var refused: [Int]
    /// Ports that never answered: closed behind a firewall, or only slow.
    var timedOut: [Int]
    /// Port to the certificate it showed.
    var certificates: [Int: LANCertificate]

    init(open: [Int], refused: [Int] = [], timedOut: [Int] = [], certificates: [Int: LANCertificate] = [:]) {
        self.open = open
        self.refused = refused
        self.timedOut = timedOut
        self.certificates = certificates
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        open = try c.decodeIfPresent([Int].self, forKey: .open) ?? []
        refused = try c.decodeIfPresent([Int].self, forKey: .refused) ?? []
        timedOut = try c.decodeIfPresent([Int].self, forKey: .timedOut) ?? []
        certificates = try c.decodeIfPresent([Int: LANCertificate].self, forKey: .certificates) ?? [:]
    }

    /// True when some port answered, so silence on another one is not just a sleeping device.
    var tcpAnswered: Bool { !open.isEmpty || !refused.isEmpty }
}

/// What change history keeps of a certificate.
struct LANCertificate: Codable, Equatable {
    var sha256: String
    var subject: String?
    var issuer: String?

    init(sha256: String, subject: String? = nil, issuer: String? = nil) {
        self.sha256 = sha256
        self.subject = subject
        self.issuer = issuer
    }

    /// The first builds stored only the hash, as plain text.
    init(from decoder: Decoder) throws {
        if let hash = try? decoder.singleValueContainer().decode(String.self) {
            self.init(sha256: hash)
            return
        }
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(sha256: try c.decode(String.self, forKey: .sha256), subject: try c.decodeIfPresent(String.self, forKey: .subject),
                  issuer: try c.decodeIfPresent(String.self, forKey: .issuer))
    }

    /// Whether the name or issuer differs from `earlier`; nil when the earlier one has neither, so there is nothing to compare.
    func hasNewIdentity(since earlier: LANCertificate) -> Bool? {
        guard earlier.subject != nil || earlier.issuer != nil else { return nil }
        return subject != earlier.subject || issuer != earlier.issuer
    }
}

/// One row of the current scan, reduced to the evidence matching needs.
struct LANObservation: Equatable {
    var rowID: UUID
    var name: String?
    var ip: String?
    var ipv4s: [String]
    var macs: [String]
    var hostNames: [String]
    var manufacturer: String?
    var type: String?
    var settled: Bool
    var answered: Bool
    var seenAt: Date
    var isOwnPhone: Bool
    var isGateway: Bool
    /// Nil when this scan did not probe the device.
    var probed: LANProbeSnapshot?
    /// What the device sent this scan; `name`, `ip`, `manufacturer` and `type` stay nil here.
    var sent: LANLastObserved

    init(rowID: UUID = UUID(), name: String? = nil, ip: String? = nil, ipv4s: [String] = [], macs: [String] = [],
         hostNames: [String] = [], manufacturer: String? = nil, type: String? = nil, settled: Bool = true,
         answered: Bool = true, seenAt: Date, isOwnPhone: Bool = false, isGateway: Bool = false, probed: LANProbeSnapshot? = nil,
         sent: LANLastObserved = LANLastObserved()) {
        self.rowID = rowID
        self.name = name
        self.ip = ip
        self.ipv4s = ipv4s
        self.macs = macs
        self.hostNames = hostNames
        self.manufacturer = manufacturer
        self.type = type
        self.settled = settled
        self.answered = answered
        self.seenAt = seenAt
        self.isOwnPhone = isOwnPhone
        self.isGateway = isGateway
        self.probed = probed
        self.sent = sent
    }
}

/// What `resolve` decides for one row, before anything is written.
enum LANMatch: Equatable {
    case match(UUID)
    /// A new record, with the records worth suggesting it be linked to.
    case new(suggest: [UUID])
    case ambiguous
    /// An IP-only row whose address belongs to an identified record.
    case held(UUID)
    case newAddress
    /// An IP-only row with no usable IPv4 address.
    case noIdentity
}

enum LANBinding: Equatable {
    case record(UUID)
    /// An IP-only row whose address belongs to an identified record: nothing is written.
    case held(UUID)
    case ambiguous
    case unmatched
}

struct LANSuggestion: Equatable {
    var a: UUID
    var b: UUID
}

struct LANReconcileResult: Equatable {
    var records: [LANRecord]
    var bindings: [UUID: LANBinding]
    var suggestions: [LANSuggestion]
    /// For each row, the records it could be but was not matched to: several fit, or only the name does.
    var ambiguousCandidates: [UUID: [UUID]] = [:]
    /// Records this pass removed as duplicates, each with the record that took them in.
    var absorbed: [UUID: UUID] = [:]
}

enum LANMatcher {
    static let maxLocalMACs = 4

    // MARK: normalization

    /// Lowercase colon form, or nil for anything that cannot be a device's own address.
    static func normalizeMAC(_ raw: String) -> String? {
        guard let octets = macOctets(raw), isOwnMAC(octets) else { return nil }
        return octets.joined(separator: ":")
    }

    /// The six two-digit lowercase hex octets of a well-formed address, nil when the text is not shaped like one.
    /// Accepts colon, dash and dot forms and pads single-digit octets.
    static func macOctets(_ raw: String) -> [String]? {
        let s = raw.trimmingCharacters(in: .whitespaces).lowercased()
        var octets: [String]
        if s.contains(":") || s.contains("-") {
            octets = s.split(omittingEmptySubsequences: false, whereSeparator: { $0 == ":" || $0 == "-" }).map(String.init)
            guard octets.count == 6, octets.allSatisfy({ (1...2).contains($0.count) }) else { return nil }
            octets = octets.map { $0.count == 1 ? "0" + $0 : $0 }
        } else {
            let hex = s.replacingOccurrences(of: ".", with: "")
            guard hex.count == 12 else { return nil }
            let chars = Array(hex)
            octets = stride(from: 0, to: 12, by: 2).map { String(chars[$0...$0 + 1]) }
        }
        guard octets.allSatisfy({ $0.allSatisfy { $0.isASCII && $0.isHexDigit } }) else { return nil }
        return octets
    }

    /// False for addresses no single device owns: all zeros, all ones, multicast, the VRRP virtual router range and 02:00:00:00:00:00,
    /// which iOS returns in place of a hidden address.
    static func isOwnMAC(_ octets: [String]) -> Bool {
        let b = octets.compactMap { UInt8($0, radix: 16) }
        guard b.count == 6 else { return false }
        if b.allSatisfy({ $0 == 0 }) || b.allSatisfy({ $0 == 0xff }) { return false }
        if b[0] & 1 == 1 || b == [2, 0, 0, 0, 0, 0] { return false }
        if b[0] == 0 && b[1] == 0 && b[2] == 0x5e && b[3] == 0 && b[4] == 1 { return false }
        return true
    }

    static func isLocallyAdministered(_ mac: String) -> Bool {
        guard let n = normalizeMAC(mac), let first = UInt8(n.prefix(2), radix: 16) else { return false }
        return first & 2 != 0
    }

    /// Lowercase without one trailing dot; nil for empty, localhost and IP literals.
    static func normalizeHost(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasSuffix(".") { s.removeLast() }
        guard !s.isEmpty, s != "localhost", !isIPLiteral(s) else { return nil }
        return s
    }

    private static func isIPLiteral(_ s: String) -> Bool {
        var v4 = in_addr(), v6 = in6_addr()
        let bare = s.split(separator: "%", maxSplits: 1).first.map(String.init) ?? s
        return inet_pton(AF_INET, s, &v4) == 1 || inet_pton(AF_INET6, bare, &v6) == 1
    }

    private static func usableIPv4(_ s: String) -> Bool {
        var v4 = in_addr()
        return inet_pton(AF_INET, s, &v4) == 1 && !s.hasPrefix("169.254.")
    }

    // MARK: networks

    /// The strongest anchor known on both sides decides: gateway MAC, then UDN sets; otherwise the subnet.
    static func compatible(_ a: LANNetwork, _ b: LANNetwork) -> Bool {
        if let x = a.knownGatewayMAC, let y = b.knownGatewayMAC { return x == y }
        if !a.gatewayUDNs.isEmpty, !b.gatewayUDNs.isEmpty { return !Set(a.gatewayUDNs).isDisjoint(with: b.gatewayUDNs) }
        return a.subnet == b.subnet
    }

    /// Whether two scans were surely on one network: the same router ID, else the same Wi-Fi name and subnet. A shared subnet alone
    /// proves nothing, since most home networks use the same few.
    static func anchored(_ a: LANNetwork, _ wifiA: WiFiNetwork?, _ b: LANNetwork, _ wifiB: WiFiNetwork?) -> Bool {
        if let x = a.knownGatewayMAC, let y = b.knownGatewayMAC { return x == y }
        if !a.gatewayUDNs.isEmpty, !b.gatewayUDNs.isEmpty { return !Set(a.gatewayUDNs).isDisjoint(with: b.gatewayUDNs) }
        guard let x = wifiA?.ssid, let y = wifiB?.ssid else { return false }
        return x == y && a.subnet == b.subnet
    }

    // MARK: evidence

    private struct Evidence {
        var global: [String] = []
        var local: [String] = []
        var hosts: [String] = []
        var ips: [String] = []
        /// Normalized key to the value as received, only where they differ.
        var raw: [String: String] = [:]
        var hasIdentity: Bool { !global.isEmpty || !local.isEmpty || !hosts.isEmpty }
    }

    private static func evidence(_ o: LANObservation, dropped: Set<String>) -> Evidence {
        var e = Evidence()
        for raw in o.macs {
            guard let m = normalizeMAC(raw), !dropped.contains(m) else { continue }
            noteRaw(&e, raw.trimmingCharacters(in: .whitespacesAndNewlines), key: m)
            if isLocallyAdministered(m) {
                if !e.local.contains(m) { e.local.append(m) }
            } else if !e.global.contains(m) {
                e.global.append(m)
            }
        }
        for raw in o.hostNames {
            guard let h = normalizeHost(raw) else { continue }
            noteRaw(&e, raw.trimmingCharacters(in: .whitespacesAndNewlines), key: h)
            if !e.hosts.contains(h) { e.hosts.append(h) }
        }
        for ip in ([o.ip].compactMap { $0 } + o.ipv4s) where usableIPv4(ip) && !e.ips.contains(ip) { e.ips.append(ip) }
        return e
    }

    private static func noteRaw(_ e: inout Evidence, _ raw: String, key: String) {
        if raw != key, e.raw[key] == nil { e.raw[key] = raw }
    }

    /// MACs shared by two rows, counting the gateway MAC only on gateway rows.
    private static func sharedMACs(_ rows: [LANObservation], gatewayMAC: String?) -> Set<String> {
        var counts: [String: Int] = [:]
        for o in rows {
            for m in Set(o.macs.compactMap(normalizeMAC)) where m != gatewayMAC || o.isGateway { counts[m, default: 0] += 1 }
        }
        return Set(counts.filter { $0.value >= 2 }.keys)
    }

    /// The MACs reconcile ignores for `o`: those shared by two rows of `rows`, and the gateway's on a non-gateway row.
    static func droppedMACs(for o: LANObservation, among rows: [LANObservation], network: LANNetwork) -> Set<String> {
        let gatewayMAC = network.knownGatewayMAC
        var d = sharedMACs(rows, gatewayMAC: gatewayMAC)
        if let gatewayMAC, !o.isGateway { d.insert(gatewayMAC) }
        return d
    }

    private static func macKey(_ id: LANIdentifier) -> String? { id.kind == .mac ? normalizeMAC(id.value) : nil }
    private static func hostKey(_ id: LANIdentifier) -> String? { id.kind == .host ? normalizeHost(id.value) : nil }

    /// The record's host names that are not a default such as "android".
    static func distinctHosts(_ r: LANRecord) -> Set<String> { Set(r.identifiers.compactMap(hostKey).filter { !isDefaultHost($0) }) }

    /// False when the user kept the two apart or both have a hardware MAC and share none.
    static func mayBeSame(_ a: LANRecord, _ b: LANRecord) -> Bool {
        guard !a.keptSeparate.contains(b.id), !b.keptSeparate.contains(a.id) else { return false }
        let x = globalMACs(a), y = globalMACs(b)
        return x.isEmpty || y.isEmpty || !x.isDisjoint(with: y)
    }

    private static func globalMACs(_ r: LANRecord) -> Set<String> {
        Set(r.identifiers.compactMap(macKey).filter { !isLocallyAdministered($0) })
    }

    private static func hasGlobalMAC(_ r: LANRecord) -> Bool { !globalMACs(r).isEmpty }

    private static func sameGroup(_ a: LANRecord, _ b: LANRecord) -> Bool {
        a.id == b.id || (a.linkID != nil && a.linkID == b.linkID) || a.linkID == b.id || b.linkID == a.id
    }

    /// Linked candidates count as one, the primary winning.
    private static func collapse(_ candidates: [LANRecord]) -> [LANRecord] {
        var order: [UUID?] = []
        var best: [UUID?: LANRecord] = [:]
        for r in candidates {
            let key: UUID? = r.linkID ?? r.id
            if let cur = best[key] {
                if r.id == r.linkID || (cur.id != cur.linkID && r.id.uuidString < cur.id.uuidString) { best[key] = r }
            } else {
                best[key] = r
                order.append(key)
            }
        }
        return order.compactMap { best[$0] }
    }

    // MARK: resolve

    /// `live` is every row of the scan, which tells whether another one has the same name.
    static func resolve(_ obs: LANObservation, in records: [LANRecord], network: LANNetwork,
                        droppedMACs: Set<String> = [], live: [LANObservation] = []) -> LANMatch {
        decide(obs, in: records, network: network, droppedMACs: droppedMACs, live: live).match
    }

    private struct Decision {
        var match: LANMatch
        /// The records the row could be but is not matched to.
        var candidates: [UUID] = []
        /// The unedited record that held the row until now, to be folded into the match.
        var folds: UUID?
    }

    /// The match on this network's evidence, then on a host name saved on another network.
    private static func decide(_ obs: LANObservation, in records: [LANRecord], network: LANNetwork,
                               droppedMACs: Set<String>, live: [LANObservation]) -> Decision {
        let (match, ids) = resolveWithCandidates(obs, in: records, network: network, droppedMACs: droppedMACs)
        var current: LANRecord?
        switch match {
        case .match(let id): current = records.first { $0.id == id }
        case .new: break
        default: return Decision(match: match, candidates: ids)
        }
        let ev = evidence(obs, dropped: droppedMACs)
        let named = collapse(records.filter { r in
            r.isEdited && !(current.map { sameGroup($0, r) } ?? false) && r.identifiers.contains { hostKey($0).map(ev.hosts.contains) ?? false }
        })
        guard named.count == 1, let saved = named.first, canJoin(obs, ev, current, saved, records, network, live) else {
            return Decision(match: match, candidates: named.map(\.id))
        }
        return Decision(match: .match(saved.id), folds: current?.id)
    }

    /// Whether the name is enough to call a row the saved device: nobody else live has it, it is no default name and nothing contradicts.
    private static func canJoin(_ obs: LANObservation, _ ev: Evidence, _ current: LANRecord?, _ saved: LANRecord, _ records: [LANRecord],
                                _ network: LANNetwork, _ live: [LANObservation]) -> Bool {
        if let current, current.isEdited || !isSuggestable(current, saved) { return false }
        guard obs.isOwnPhone == (saved.ownPhone == true) else { return false }
        let mine = Set(ev.global).union(current.map(globalMACs) ?? []), theirs = globalMACs(saved)
        guard mine.isEmpty || theirs.isEmpty || !mine.isDisjoint(with: theirs) else { return false }
        let savedTypes = [saved.lastObserved.type, saved.typeOverride].compactMap(tellingType)
        if let type = tellingType(obs.type), !savedTypes.isEmpty, !savedTypes.contains(type) { return false }
        let others = live.filter { $0.rowID != obs.rowID }
        let savedHosts = Set(saved.identifiers.compactMap(hostKey))
        let isUnique = ev.hosts.contains { host in
            savedHosts.contains(host) && !isDefaultHost(host) && !others.contains { $0.hostNames.contains { normalizeHost($0) == host } }
        }
        return isUnique && !others.contains {
            resolveWithCandidates($0, in: records, network: network, droppedMACs: self.droppedMACs(for: $0, among: live, network: network)).0 == .match(saved.id)
        }
    }

    /// Names devices ship with, which say nothing about whose device it is.
    private static let defaultHostNames: Set<String> = [
        "iphone", "ipad", "macbook", "macbook-pro", "macbook-air", "imac", "mac", "mac-mini", "mac-studio", "mac-pro", "apple-tv",
        "android", "localhost", "router", "printer", "raspberrypi", "ubuntu", "debian", "openwrt", "espressif", "esp32", "nas",
        "chromecast", "roku", "desktop", "laptop", "pc", "server", "hp", "brother", "epson", "canon"
    ]

    /// True for a default name in any domain, also with a number after it such as "iphone-2".
    static func isDefaultHost(_ host: String) -> Bool {
        var name = host.prefix { $0 != "." }
        if let dash = name.lastIndex(of: "-"), dash != name.index(before: name.endIndex),
           name[name.index(after: dash)...].allSatisfy(\.isNumber) { name = name[..<dash] }
        return name.isEmpty || defaultHostNames.contains(String(name))
    }

    /// Nil for the types that say too little to contradict another one. A payment terminal is known by its maker, so its
    /// services may have given an older record another type. An iPad can be read as a phone until it gives its name.
    private static func tellingType(_ type: String?) -> String? {
        let weak: [DeviceType] = [.unknown, .apple, .watch, .paymentTerminal]
        if type == DeviceType.tablet.rawValue { return DeviceType.phone.rawValue }
        return weak.contains { $0.rawValue == type } ? nil : type
    }

    /// The match plus, for an ambiguous row, the records it could be.
    private static func resolveWithCandidates(_ obs: LANObservation, in records: [LANRecord], network: LANNetwork,
                                              droppedMACs: Set<String> = []) -> (LANMatch, [UUID]) {
        let ev = evidence(obs, dropped: droppedMACs)
        guard ev.hasIdentity else { return resolveAddress(ev, records, network) }

        let byGlobal = collapse(records.filter { r in r.identifiers.contains { macKey($0).map(ev.global.contains) ?? false } })
        if byGlobal.count > 1 { return (.ambiguous, byGlobal.map(\.id)) }
        if let only = byGlobal.first { return (.match(only.id), []) }

        var vetoed: [UUID] = []
        let byHost = records.filter { r in
            r.identifiers.contains { id in hostKey(id).map(ev.hosts.contains) ?? false && compatible(id.network, network) }
        }.filter { r in
            if !ev.global.isEmpty && hasGlobalMAC(r) { vetoed.append(r.id); return false }
            return true
        }
        let hostCandidates = collapse(byHost)
        if hostCandidates.count > 1 { return (.ambiguous, hostCandidates.map(\.id)) }
        if let only = hostCandidates.first { return (.match(only.id), []) }

        let byLocal = collapse(records.filter { r in
            r.identifiers.contains { id in macKey(id).map(ev.local.contains) ?? false && compatible(id.network, network) }
        })
        if byLocal.count > 1 { return (.ambiguous, byLocal.map(\.id)) }
        if let only = byLocal.first { return (.match(only.id), []) }

        return (.new(suggest: vetoed + editedEntries(records, ips: ev.ips, network)), [])
    }

    private static func editedEntries(_ records: [LANRecord], ips: [String], _ network: LANNetwork) -> [UUID] {
        records.filter { $0.isAddressEntry && $0.isEdited && holds($0, ips: ips, network) }.map(\.id)
    }

    private static func holdsHost(_ r: LANRecord, _ host: String, _ network: LANNetwork) -> Bool {
        r.identifiers.contains { hostKey($0) == host && compatible($0.network, network) }
    }

    private static func holds(_ r: LANRecord, ips: [String], _ network: LANNetwork) -> Bool {
        r.identifiers.contains { $0.kind == .ip && ips.contains($0.value) && compatible($0.network, network) }
    }

    private static func resolveAddress(_ ev: Evidence, _ records: [LANRecord], _ network: LANNetwork) -> (LANMatch, [UUID]) {
        guard let ip = ev.ips.first else { return (.noIdentity, []) }
        let holders = records.filter { holds($0, ips: [ip], network) }
        let entries = collapse(holders.filter(\.isAddressEntry))
        if entries.count > 1 { return (.ambiguous, entries.map(\.id)) }
        if let entry = entries.first { return (.match(entry.id), []) }
        if let held = collapse(holders).first { return (.held(held.id), []) }
        return (.newAddress, [])
    }

    // MARK: reconcile

    /// `live` is every row of the scan when `observations` leaves some out.
    static func reconcile(_ observations: [LANObservation], records: [LANRecord], network: LANNetwork?,
                          limit: Int = 500, live: [LANObservation]? = nil) -> LANReconcileResult {
        let live = live ?? observations
        var bindings: [UUID: LANBinding] = [:]
        var candidates: [UUID: [UUID]] = [:]
        guard let network, !network.subnet.isEmpty else {
            for o in observations { bindings[o.rowID] = .unmatched }
            return LANReconcileResult(records: records, bindings: bindings, suggestions: [])
        }
        var recs = records
        let gatewayMAC = network.knownGatewayMAC
        let shared = sharedMACs(observations, gatewayMAC: gatewayMAC)
        func dropped(_ o: LANObservation) -> Set<String> {
            var d = shared
            if let gatewayMAC, !o.isGateway { d.insert(gatewayMAC) }
            return d
        }
        let eligible = observations.filter { $0.settled && $0.answered }
        retag(&recs, rows: eligible, network: network, dropped: dropped)

        var touched = Set<UUID>()
        var claimed: [UUID: Set<String>] = [:]
        var absorbed: [UUID: UUID] = [:]
        var pairs: [(UUID, UUID)] = []
        let identified = eligible.filter { evidence($0, dropped: dropped($0)).hasIdentity }
        let addressOnly = eligible.filter { !evidence($0, dropped: dropped($0)).hasIdentity }
        for o in identified + addressOnly {
            let ev = evidence(o, dropped: dropped(o))
            var target: UUID
            let decision = decide(o, in: recs, network: network, droppedMACs: dropped(o), live: live)
            candidates[o.rowID] = decision.candidates
            switch decision.match {
            case .ambiguous: bindings[o.rowID] = .ambiguous; continue
            case .held(let id): bindings[o.rowID] = .held(id); continue
            case .noIdentity: bindings[o.rowID] = .unmatched; continue
            case .match(let id):
                target = id
                if let old = decision.folds, let owner = recs.first(where: { $0.id == old }) {
                    fold(owner, into: id, &recs)
                    absorbed[old] = id
                    claimed[id, default: []].formUnion(claimed[old] ?? [])
                }
                if ev.hasIdentity { pairs += editedEntries(recs, ips: ev.ips, network).filter { $0 != id }.map { (id, $0) } }
            case .new(let suggest):
                let fresh = LANRecord(firstSeen: o.seenAt, lastSeen: o.seenAt)
                recs.append(fresh)
                target = fresh.id
                pairs += suggest.map { (fresh.id, $0) }
            case .newAddress:
                let fresh = LANRecord(firstSeen: o.seenAt, lastSeen: o.seenAt)
                recs.append(fresh)
                target = fresh.id
            }
            let result = write(o, ev, into: target, &recs, network, claimed: &claimed)
            pairs += result.pairs
            absorbed.merge(result.removed) { _, new in new }
            touched.insert(result.id)
            bindings[o.rowID] = .record(result.id)
        }
        for (row, binding) in bindings {
            guard case .record(var id) = binding else { continue }
            var hops = 0
            while let to = absorbed[id], hops < 8 { id = to; hops += 1 }
            bindings[row] = .record(id)
        }
        for o in observations where !(o.settled && o.answered) {
            let decision = decide(o, in: recs, network: network, droppedMACs: dropped(o), live: live)
            // Nothing is written for these rows, so a record to fold stays and is only marked.
            candidates[o.rowID] = decision.candidates + [decision.folds].compactMap { $0 }
            switch decision.match {
            case .match(let id): bindings[o.rowID] = .record(id)
            case .held(let id): bindings[o.rowID] = .held(id)
            case .ambiguous: bindings[o.rowID] = .ambiguous
            default: bindings[o.rowID] = .unmatched
            }
        }
        recs = repairGroups(prune(recs, keeping: touched, limit: limit))
        var seen = Set<Set<UUID>>()
        let suggestions = pairs.compactMap { a, b -> LANSuggestion? in
            guard let ra = recs.first(where: { $0.id == a }), let rb = recs.first(where: { $0.id == b }),
                  isSuggestable(ra, rb), seen.insert([a, b]).inserted else { return nil }
            return LANSuggestion(a: a, b: b)
        }
        let remaining = Set(recs.map(\.id))
        // Candidates absorbed into another record by this pass follow it, like bindings do.
        func followed(_ start: UUID) -> UUID {
            var id = start
            var hops = 0
            while let to = absorbed[id], hops < 8 { id = to; hops += 1 }
            return id
        }
        let kept = candidates.mapValues { ids in
            var seenIDs = Set<UUID>()
            return ids.map(followed).filter { remaining.contains($0) && seenIDs.insert($0).inserted }
        }.filter { !$0.value.isEmpty }
        return LANReconcileResult(records: recs, bindings: bindings, suggestions: suggestions, ambiguousCandidates: kept,
                                  absorbed: absorbed.mapValues(followed).filter { remaining.contains($0.value) })
    }

    private struct WriteResult {
        var id: UUID
        var pairs: [(UUID, UUID)]
        /// Records this write removed, each mapped to the record that absorbed it.
        var removed: [UUID: UUID]
    }

    private struct IDKey: Hashable {
        var kind: LANIdentifierKind
        var value: String
        var network: LANNetwork
    }

    private static func dedupe(_ ids: [LANIdentifier]) -> [LANIdentifier] {
        var seen = Set<IDKey>()
        return ids.filter { seen.insert(IDKey(kind: $0.kind, value: $0.value, network: $0.network)).inserted }
    }

    private static func unique(_ ids: [UUID]) -> [UUID] {
        var seen = Set<UUID>()
        return ids.filter { seen.insert($0).inserted }
    }

    /// Removes `gone`, carrying its kept-separate pairs to `id` and rewriting the counterparts so none dangle.
    private static func absorb(_ gone: LANRecord, into id: UUID, _ recs: inout [LANRecord]) {
        recs.removeAll { $0.id == gone.id }
        for k in recs.indices {
            if recs[k].id == id {
                recs[k].keptSeparate = unique(recs[k].keptSeparate + gone.keptSeparate).filter { $0 != id && $0 != gone.id }
            } else if recs[k].keptSeparate.contains(gone.id) {
                recs[k].keptSeparate = unique(recs[k].keptSeparate.map { $0 == gone.id ? id : $0 })
            }
        }
    }

    /// Moves an unedited record's identifiers and dates into the saved record of the same device.
    private static func fold(_ owner: LANRecord, into id: UUID, _ recs: inout [LANRecord]) {
        guard let j = recs.firstIndex(where: { $0.id == id }) else { return }
        recs[j].identifiers = dedupe(recs[j].identifiers + owner.identifiers)
        recs[j].firstSeen = min(recs[j].firstSeen, owner.firstSeen)
        recs[j].lastSeen = max(recs[j].lastSeen, owner.lastSeen)
        recs[j].lastObserved.fill(from: owner.lastObserved)
        absorb(owner, into: id, &recs)
    }

    /// Writes one row's evidence into its record and returns the records worth suggesting to link.
    private static func write(_ o: LANObservation, _ ev: Evidence, into target: UUID, _ recs: inout [LANRecord],
                              _ network: LANNetwork, claimed: inout [UUID: Set<String>]) -> WriteResult {
        var id = target
        var removed: [UUID: UUID] = [:]
        var pairs: [(UUID, UUID)] = []
        guard let first = recs.firstIndex(where: { $0.id == id }) else { return WriteResult(id: id, pairs: [], removed: [:]) }

        // A named record holding the host name keeps its identity: the unedited MAC owner folds into it.
        if !ev.global.isEmpty, !recs[first].isEdited,
           let j = recs.indices.filter({ j in
               j != first && recs[j].isEdited && !hasGlobalMAC(recs[j]) && !sameGroup(recs[j], recs[first])
                   && ev.hosts.contains { holdsHost(recs[j], $0, network) }
           }).min(by: { l, r in
               recs[l].lastSeen != recs[r].lastSeen ? recs[l].lastSeen > recs[r].lastSeen : recs[l].id.uuidString < recs[r].id.uuidString
           }) {
            let owner = recs[first]
            let holderID = recs[j].id
            fold(owner, into: holderID, &recs)
            removed[owner.id] = holderID
            id = holderID
        }
        guard let i = recs.firstIndex(where: { $0.id == id }) else { return WriteResult(id: id, pairs: [], removed: removed) }
        var r = recs[i]

        // A visit re-anchors stored networks only when the record already held one of the row's MACs or already had an anchor.
        let carriesAnchor = r.identifiers.contains {
            compatible($0.network, network) && ($0.network.knownGatewayMAC != nil || !$0.network.gatewayUDNs.isEmpty)
        }
        let viaMAC = r.identifiers.contains { macKey($0).map { ev.global.contains($0) || ev.local.contains($0) } ?? false }
        if carriesAnchor || viaMAC {
            for n in r.identifiers.indices where compatible(r.identifiers[n].network, network) {
                r.identifiers[n].network = r.identifiers[n].network.merged(with: network)
            }
        }
        func add(_ kind: LANIdentifierKind, _ value: String) {
            let raw = ev.raw[value]
            if let n = r.identifiers.firstIndex(where: { $0.kind == kind && $0.value == value && compatible($0.network, network) }) {
                if let raw, r.identifiers[n].raw != raw { r.identifiers[n].raw = raw }
            } else {
                r.identifiers.append(LANIdentifier(kind: kind, value: value, network: network, raw: raw))
            }
        }
        for m in ev.global { add(.mac, m) }
        for m in ev.local {
            if let n = r.identifiers.firstIndex(where: { $0.kind == .mac && $0.value == m && compatible($0.network, network) }) {
                var seen = r.identifiers.remove(at: n)
                if let raw = ev.raw[m] { seen.raw = raw }
                r.identifiers.append(seen)
            } else {
                add(.mac, m)
            }
        }
        let locals = r.identifiers.indices.filter {
            (macKey(r.identifiers[$0]).map(isLocallyAdministered) ?? false) && compatible(r.identifiers[$0].network, network)
        }
        for n in locals.dropLast(maxLocalMACs).reversed() { r.identifiers.remove(at: n) }

        var shed = Set<UUID>()
        for h in ev.hosts {
            for j in recs.indices where recs[j].id != id && !sameGroup(recs[j], r) && holdsHost(recs[j], h, network) {
                if !ev.global.isEmpty && !hasGlobalMAC(recs[j]) && !recs[j].isEdited {
                    recs[j].identifiers.removeAll { hostKey($0) == h && compatible($0.network, network) }
                    shed.insert(recs[j].id)
                }
                pairs.append((id, recs[j].id))
            }
            add(.host, h)
        }

        var earliest = r.firstSeen
        var doomed: [LANRecord] = []
        if !ev.ips.isEmpty {
            if ev.hasIdentity {
                let mine = claimed[id] ?? []
                r.identifiers.removeAll { $0.kind == .ip && compatible($0.network, network) && !mine.contains($0.value) }
                for ip in ev.ips { add(.ip, ip) }
                claimed[id] = mine.union(ev.ips)
                for j in recs.indices where recs[j].id != id && holds(recs[j], ips: ev.ips, network) {
                    if recs[j].isAddressEntry && !recs[j].isEdited {
                        earliest = min(earliest, recs[j].firstSeen)
                        doomed.append(recs[j])
                    } else if !recs[j].isAddressEntry {
                        recs[j].identifiers.removeAll { $0.kind == .ip && ev.ips.contains($0.value) && compatible($0.network, network) }
                        shed.insert(recs[j].id)
                    }
                }
            } else {
                for ip in ev.ips { add(.ip, ip) }
            }
        }
        // An unedited record left with nothing but addresses would linger under its old name.
        for sid in shed where !doomed.contains(where: { $0.id == sid }) {
            if let j = recs.firstIndex(where: { $0.id == sid }), !recs[j].isEdited,
               recs[j].identifiers.isEmpty || recs[j].isAddressEntry {
                doomed.append(recs[j])
            }
        }

        r.firstSeen = min(earliest, o.seenAt)
        r.lastSeen = max(r.lastSeen, o.seenAt)
        r.lastObserved.name = o.name ?? r.lastObserved.name
        r.lastObserved.ip = o.ip ?? ev.ips.first ?? r.lastObserved.ip
        r.lastObserved.manufacturer = o.manufacturer ?? r.lastObserved.manufacturer
        r.lastObserved.type = o.type ?? r.lastObserved.type
        r.lastObserved.take(o.sent, probed: o.probed != nil)
        if o.isOwnPhone { r.ownPhone = true } else if r.isAddressEntry { r.ownPhone = nil }
        if let k = recs.firstIndex(where: { $0.id == id }) { recs[k] = r }
        for gone in doomed {
            absorb(gone, into: id, &recs)
            removed[gone.id] = id
        }
        return WriteResult(id: id, pairs: pairs, removed: removed)
    }

    // MARK: router replacement

    /// When enough stored devices answer on the same subnet under a new gateway, the old network's identifiers follow.
    /// Host-name hits count only while no gateway MAC is known; hits must also cover half of the old network's devices.
    private static func retag(_ recs: inout [LANRecord], rows: [LANObservation], network: LANNetwork,
                              dropped: (LANObservation) -> Set<String>) {
        var olds: [LANNetwork] = []
        for r in recs where !r.isAddressEntry {
            for id in r.identifiers where id.kind != .ip && id.network.subnet == network.subnet
                && !compatible(id.network, network) && !olds.contains(id.network) {
                olds.append(id.network)
            }
        }
        let hostsCount = network.knownGatewayMAC == nil
        for old in olds {
            let members = recs.filter { !$0.isAddressEntry && $0.identifiers.contains { $0.kind != .ip && $0.network == old } }
            var macHits = Set<UUID>(), hostHits = Set<UUID>()
            for o in rows where !o.isOwnPhone {
                let ev = evidence(o, dropped: dropped(o))
                for r in members {
                    if r.identifiers.contains(where: { $0.network == old && (macKey($0).map(ev.global.contains) ?? false) }) {
                        macHits.insert(r.id)
                    }
                    if r.identifiers.contains(where: { $0.network == old && (hostKey($0).map(ev.hosts.contains) ?? false) }) {
                        hostHits.insert(r.id)
                    }
                }
            }
            let macMembers = members.filter(hasGlobalMAC)
            let byMAC = macHits.count >= 2 && macHits.count * 2 >= macMembers.count
            let byHost = hostsCount && hostHits.count >= 3 && hostHits.count * 2 >= members.count
            guard byMAC || byHost else { continue }
            for i in recs.indices where !recs[i].isAddressEntry {
                for n in recs[i].identifiers.indices where recs[i].identifiers[n].kind != .ip && recs[i].identifiers[n].network == old {
                    recs[i].identifiers[n].network = network
                }
                recs[i].identifiers = dedupe(recs[i].identifiers)
            }
        }
    }

    // MARK: user actions and housekeeping

    /// "Save as a separate device": the row's address moves from identified records to a new address entry.
    static func saveSeparate(_ obs: LANObservation, records: [LANRecord], network: LANNetwork) -> [LANRecord] {
        guard let ip = evidence(obs, dropped: []).ips.first else { return records }
        var out = records
        var entry = LANRecord(firstSeen: obs.seenAt, lastSeen: obs.seenAt,
                              identifiers: [LANIdentifier(kind: .ip, value: ip, network: network)],
                              lastObserved: LANLastObserved(name: obs.name, ip: ip, manufacturer: obs.manufacturer, type: obs.type))
        entry.lastObserved.take(obs.sent, probed: obs.probed != nil)
        for i in out.indices where !out[i].isAddressEntry && holds(out[i], ips: [ip], network) {
            out[i].identifiers.removeAll { $0.kind == .ip && $0.value == ip && compatible($0.network, network) }
            out[i].keptSeparate.append(entry.id)
            entry.keptSeparate.append(out[i].id)
        }
        out.append(entry)
        return out
    }

    /// A group whose primary is gone promotes its oldest member, then the lowest id; a group of one is unlinked.
    static func repairGroups(_ records: [LANRecord]) -> [LANRecord] {
        var out = records
        let groups = Dictionary(grouping: records.indices.filter { records[$0].linkID != nil }) { records[$0].linkID! }
        for (group, members) in groups {
            if members.count == 1 {
                out[members[0]].linkID = nil
            } else if !members.contains(where: { records[$0].id == group }) {
                let primary = members.map { records[$0] }.min {
                    ($0.firstSeen, $0.id.uuidString) < ($1.firstSeen, $1.id.uuidString)
                }!
                for i in members { out[i].linkID = primary.id }
            }
        }
        let ids = Set(out.map(\.id))
        for i in out.indices { out[i].keptSeparate = out[i].keptSeparate.filter { ids.contains($0) } }
        return out
    }

    /// Drops the oldest unedited records beyond `limit`; edited and `keeping` records stay.
    static func prune(_ records: [LANRecord], keeping: Set<UUID>, limit: Int = 500) -> [LANRecord] {
        let excess = records.filter { !$0.isEdited }.count - limit
        guard excess > 0 else { return records }
        let doomed = records.filter { !$0.isEdited && !keeping.contains($0.id) }
            .sorted { ($0.lastSeen, $0.id.uuidString) < ($1.lastSeen, $1.id.uuidString) }
            .prefix(excess).map(\.id)
        let gone = Set(doomed)
        return records.filter { !gone.contains($0.id) }
    }

    /// A possible duplicate worth showing: not already one group and not kept separate by the user.
    static func isSuggestable(_ a: LANRecord, _ b: LANRecord) -> Bool {
        !sameGroup(a, b) && !a.keptSeparate.contains(b.id) && !b.keptSeparate.contains(a.id)
    }
}

extension LANNetwork {
    /// The router's MAC when it identifies a router; a placeholder saved by an earlier version stays stored but counts as unknown.
    var knownGatewayMAC: String? { gatewayMAC.flatMap(LANMatcher.normalizeMAC) }

    /// Adds anchors the other side knows; never erases one.
    func merged(with other: LANNetwork) -> LANNetwork {
        LANNetwork(subnet: subnet, gatewayMAC: knownGatewayMAC == nil ? other.knownGatewayMAC ?? gatewayMAC : gatewayMAC,
                   gatewayUDNs: gatewayUDNs + other.gatewayUDNs.filter { !gatewayUDNs.contains($0) })
    }
}
