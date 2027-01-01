/// Where a piece of enrichment data came from; used only to order precedence
/// when two sources disagree. Never shown to the user directly.
public enum EnrichmentSource: Int, Comparable, CaseIterable, Codable, Sendable {
    case ubiquitiDiscovery   // ground truth: the device told us
    case asusDiscovery       // ground truth: the device told us (ASUS infosvr)
    case jnapHnapDiscovery   // ground truth: the device told us (Linksys JNAP / HNAP)
    case googleWifiDiscovery // ground truth: the device told us (Google Wifi /api/v1/status)
    case arpTableLookup      // iOS 27+ sysctl ARP-table read (topology-observation entitlement): real per-IP link-layer MAC, not ground truth (see isGroundTruth)
    case ouiLookup           // what Bonjour records gave: a TXT MAC, resolved through the OUI table, or a maker
    case netBIOS             // NBSTAT name table and adapter address
    case ssdpDescription     // UPnP device-description XML
    case ssdpReply           // SSDP reply headers
    case portBanner          // TCP banner-grab guess
    case reverseDNS          // the router's name for the address
    case ttlGuess            // weakest: IP TTL heuristic
    case samsungTV           // ground truth: the TV's own description

    private static let byName = Dictionary(uniqueKeysWithValues: allCases.map { ("\($0)", $0) })

    /// Saved by name, because the numbers are an order that changes when a source is added.
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer(), name = try container.decode(String.self)
        guard let source = Self.byName[name] else { throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unknown source \(name)") }
        self = source
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode("\(self)")
    }

    public static func < (lhs: EnrichmentSource, rhs: EnrichmentSource) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    /// True for sources where the device directly told us about itself via
    /// its own vendor discovery protocol (as opposed to an OUI table
    /// lookup, a UPnP description fetch, a banner-grab guess, or a TTL
    /// heuristic). `merge()` lets any ground-truth source unconditionally
    /// win mac/manufacturer/inferredOS over whatever `existing` already
    /// holds, picking the strongest ground-truth source when more than one
    /// answered. Add new vendor-discovery sources here instead of
    /// hardcoding another `$0.source == .someCase` check in `merge()`.
    ///
    /// `arpTableLookup` is deliberately excluded even though it's a real,
    /// non-guessed link-layer address: the device didn't tell us about
    /// itself, and the undocumented entitlement it depends on is unproven
    /// long-term (see todo.md item 4), so it wins the general
    /// strength-sorted fallback for `mac` (declared above `ouiLookup`) but
    /// never overrides an already-known field the way ground truth does.
    public var isGroundTruth: Bool {
        switch self {
        case .ubiquitiDiscovery, .asusDiscovery, .jnapHnapDiscovery, .googleWifiDiscovery, .samsungTV: return true
        case .arpTableLookup, .ouiLookup, .netBIOS, .ssdpDescription, .ssdpReply, .portBanner, .reverseDNS, .ttlGuess: return false
        }
    }
}

/// One probe's partial result for a single device.
public struct DeviceEnrichment {
    public let mac: String?
    public let manufacturer: String?
    public let inferredOS: String?
    public let openPorts: [Int]
    public let source: EnrichmentSource
    /// For a web port that answered with a redirect, the `Location` it sent, as received.
    public let httpRedirectByPort: [Int: String]
    /// Values received from the device, for display only.
    public var facts: [DeviceFact]
    public let certificatesByPort: [Int: TLSCertificateSummary]
    /// Systems and makers guessed per port, the winner included.
    public let guesses: [SourcedValue]
    public let makerGuesses: [SourcedValue]
    /// Hardware addresses beside `mac`, when several replies differ.
    public let otherMACs: [String]
    /// Values a probe dropped itself, by group.
    public var notKept: [DeviceFact.GroupID: Int]

    public init(mac: String?, manufacturer: String?, inferredOS: String?, openPorts: [Int], source: EnrichmentSource,
                httpRedirectByPort: [Int: String] = [:], facts: [DeviceFact] = [], certificatesByPort: [Int: TLSCertificateSummary] = [:],
                guesses: [SourcedValue] = [], makerGuesses: [SourcedValue] = [], otherMACs: [String] = [], notKept: [DeviceFact.GroupID: Int] = [:]) {
        self.mac = mac; self.manufacturer = manufacturer; self.inferredOS = inferredOS
        self.openPorts = openPorts; self.source = source; self.httpRedirectByPort = httpRedirectByPort
        self.facts = facts; self.certificatesByPort = certificatesByPort
        self.guesses = guesses; self.makerGuesses = makerGuesses; self.otherMACs = otherMACs; self.notKept = notKept
    }

    /// An earlier scan's result without what `fresh` answered again, so old and new values of one question never show together.
    public func superseded(by fresh: [DeviceEnrichment]) -> DeviceEnrichment {
        var result = self
        let newFacts = fresh.flatMap(\.facts)
        guard !newFacts.isEmpty || fresh.contains(where: { !$0.notKept.isEmpty }) else { return result }
        result.facts.removeAll { old in newFacts.contains { $0.hasSameQuestion(as: old) } }
        for answer in fresh where answer.source == source {
            for group in Set(answer.facts.map(\.group)).union(answer.notKept.keys) { result.notKept[group] = nil }
        }
        return result
    }
}

/// The subset of `DiscoveredDevice`'s fields this merge operates on, kept
/// as a plain struct here so the package has no dependency on the app
/// target's `DiscoveredDevice` type.
public struct EnrichedFields {
    public var mac: String?
    public var manufacturer: String?
    /// The maker of the network chip, once the device's own description named another manufacturer.
    public var chipMaker: String?
    public var inferredOS: String?
    public var openPorts: [Int]
    public var httpRedirectByPort: [Int: String]
    public var facts: [DeviceFact] = []
    public var certificatesByPort: [Int: TLSCertificateSummary] = [:]
    /// Every differing value with its source, strongest source first; the one that won is among them.
    public var macs: [SourcedValue] = []
    public var manufacturers: [SourcedValue] = []
    public var systems: [SourcedValue] = []
    public var notKept: [DeviceFact.GroupID: Int] = [:]

    public init(mac: String?, manufacturer: String?, inferredOS: String?, openPorts: [Int], httpRedirectByPort: [Int: String] = [:]) {
        self.mac = mac; self.manufacturer = manufacturer; self.inferredOS = inferredOS
        self.openPorts = openPorts; self.httpRedirectByPort = httpRedirectByPort
    }
}

/// Folds a batch of probe results into the fields already known for a
/// device. Ground-truth discovery replies (see `EnrichmentSource.isGroundTruth`;
/// currently Ubiquiti, ASUS, Linksys JNAP/HNAP, and Google Wifi) win outright for mac/manufacturer/inferredOS,
/// using the strongest ground-truth source when more than one answered;
/// otherwise the lowest-`rawValue` (strongest) source with a non-nil answer
/// wins per field, independently. `openPorts` is always a union, never
/// overwritten.
public func merge(existing: EnrichedFields, incoming: [DeviceEnrichment]) -> EnrichedFields {
    var result = existing

    // One that only holds facts, such as a reply that could not be read, must not hide one that names the device.
    if let groundTruth = incoming.filter({ $0.source.isGroundTruth && ($0.mac ?? $0.manufacturer ?? $0.inferredOS) != nil }).min(by: { $0.source < $1.source }) {
        result.mac = groundTruth.mac ?? result.mac
        result.manufacturer = groundTruth.manufacturer ?? result.manufacturer
        result.inferredOS = groundTruth.inferredOS ?? result.inferredOS
    }

    let byStrength = incoming.sorted { $0.source < $1.source }
    if result.mac == nil { result.mac = byStrength.first(where: { $0.mac != nil })?.mac ?? byStrength.first(where: { !$0.otherMACs.isEmpty })?.otherMACs.first }
    if result.manufacturer == nil { result.manufacturer = byStrength.first(where: { $0.manufacturer != nil })?.manufacturer }
    if result.inferredOS == nil { result.inferredOS = byStrength.first(where: { $0.inferredOS != nil })?.inferredOS }

    // A chip maker's MAC gives way to the manufacturer the device names itself.
    if let chip = result.manufacturer, MakerTypeHint.isChipMaker(chip),
       let named = incoming.first(where: { $0.source == .ssdpDescription && $0.manufacturer != nil })?.manufacturer, !MakerTypeHint.isChipMaker(named) {
        result.chipMaker = chip
        result.manufacturer = named
    }

    // Deliberately NOT applying `inferredOSFamily`'s manufacturer-based
    // fallback here. `merge()` is called incrementally (each call's
    // `existing` is a PREVIOUS call's output), and this function's own
    // precedence rule only lets a field be filled once per non-ground-truth
    // source (`result.inferredOS == nil` above). Writing a generic guess
    // into `result.inferredOS` the first time a manufacturer becomes known
    // would permanently block a later, genuinely more specific
    // non-ground-truth answer (e.g. a real "luci"/OpenWrt banner hit
    // arriving in a slower probe batch after a faster SSDP fetch already
    // resolved just the manufacturer) from ever landing, since the field
    // would no longer look empty. Callers apply `inferredOSFamily` as a
    // display-time fallback instead; see `DiscoveredDevice.displayInferredOS`,
    // which is computed fresh every time, so it can never block a real update.

    var ports = Set(result.openPorts)
    for e in incoming { ports.formUnion(e.openPorts) }
    result.openPorts = Array(ports).sorted()

    // Per port the first answer in source-strength order wins, and a port already known keeps its value.
    for e in byStrength { for (port, location) in e.httpRedirectByPort where result.httpRedirectByPort[port] == nil { result.httpRedirectByPort[port] = location } }

    for e in byStrength { result.certificatesByPort.merge(e.certificatesByPort) { first, _ in first } }

    // Sorted by where a fact stood in its reply, so the limits drop the same ones whatever order the probes answered in.
    let arrived = byStrength.flatMap { e in e.facts.enumerated().map { (source: e.source, index: $0.offset, fact: $0.element) } }.sorted {
        ($0.source.rawValue, $0.fact.origin ?? "", $0.index, $0.fact.value) < ($1.source.rawValue, $1.fact.origin ?? "", $1.index, $1.fact.value)
    }
    var known = Set(result.facts.map(\.key))
    // A fetch, which carries its path as origin, often gets the same headers as the port's own answer. Only what differs is added.
    func portValue(_ fact: DeviceFact) -> String? { fact.port.map { "\($0) \(fact.label.lowercased()): \(fact.value)" } }
    var portValues = Set(result.facts.compactMap(portValue))
    for item in arrived where known.insert(item.fact.key).inserted {
        if let value = portValue(item.fact), !portValues.insert(value).inserted, item.fact.origin != nil { continue }
        result.facts.append(item.fact)
    }
    for e in incoming { result.notKept.merge(e.notKept, uniquingKeysWith: +) }
    (result.facts, result.notKept) = FactLimits.apply(result.facts, notKept: result.notKept)

    func sourced(_ value: String?, _ source: EnrichmentSource) -> [SourcedValue] { value.map { [SourcedValue(value: $0, source: source)] } ?? [] }
    // A value known before any probe came from a Bonjour record.
    result.macs = differing(existing.macs, sourced(existing.mac, .ouiLookup),
                            byStrength.flatMap { e in sourced(e.mac, e.source) + e.otherMACs.map { SourcedValue(value: $0, source: e.source) } }) {
        $0.lowercased().filter(\.isHexDigit)
    }
    result.manufacturers = differing(existing.manufacturers, sourced(existing.manufacturer, .ouiLookup),
                                     byStrength.flatMap { $0.makerGuesses.isEmpty ? sourced($0.manufacturer, $0.source) : $0.makerGuesses }) { $0.lowercased() }
    result.systems = differing(existing.systems, sourced(existing.inferredOS, .ouiLookup),
                               byStrength.flatMap { $0.guesses.isEmpty ? sourced($0.inferredOS, $0.source) : $0.guesses }) { $0.lowercased() }
    return result
}

/// The values that differ by `key`, strongest source first; of equal ones the strongest source is named.
private func differing(_ known: [SourcedValue], _ baseline: [SourcedValue], _ incoming: [SourcedValue], key: (String) -> String) -> [SourcedValue] {
    // A merged result carries its winner in both places, and the list knows its real source.
    let start = known.isEmpty ? baseline : known
    var seen = Set<String>()
    return (start + incoming).enumerated()
        .sorted { ($0.element.source.rawValue, $0.element.port ?? 0, $0.offset) < ($1.element.source.rawValue, $1.element.port ?? 0, $1.offset) }
        .map(\.element).filter { seen.insert(key($0.value)).inserted }
}
