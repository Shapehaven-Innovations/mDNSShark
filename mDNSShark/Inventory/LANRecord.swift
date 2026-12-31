import Foundation

enum LANIdentifierKind: String, Codable, Equatable {
    case mac, host, ip
}

/// Where a device was seen. Anchors are only ever added, so a late gateway MAC or UDN never splits a network.
struct LANNetwork: Codable, Equatable, Hashable {
    var subnet: String
    var gatewayMAC: String?
    var gatewayUDNs: [String]

    init(subnet: String, gatewayMAC: String? = nil, gatewayUDNs: [String] = []) {
        self.subnet = subnet
        self.gatewayMAC = gatewayMAC
        self.gatewayUDNs = gatewayUDNs
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        subnet = try c.decode(String.self, forKey: .subnet)
        gatewayMAC = try c.decodeIfPresent(String.self, forKey: .gatewayMAC)
        gatewayUDNs = try c.decodeIfPresent([String].self, forKey: .gatewayUDNs) ?? []
    }
}

struct LANIdentifier: Codable, Equatable, Hashable {
    var kind: LANIdentifierKind
    /// The normalized comparison key.
    var value: String
    var network: LANNetwork
    /// The value as the network showed it, kept for display; nil when it equals `value`.
    var raw: String?

    init(kind: LANIdentifierKind, value: String, network: LANNetwork, raw: String? = nil) {
        self.kind = kind
        self.value = value
        self.network = network
        self.raw = raw
    }
}

/// What the last scan that heard the device showed, for display when it is offline.
struct LANLastObserved: Codable, Equatable {
    var name: String?
    var ip: String?
    var manufacturer: String?
    var type: String?

    init(name: String? = nil, ip: String? = nil, manufacturer: String? = nil, type: String? = nil) {
        self.name = name
        self.ip = ip
        self.manufacturer = manufacturer
        self.type = type
    }
}

struct LANRecord: Codable, Identifiable, Equatable {
    var id: UUID
    var userName: String?
    var notes: String
    var typeOverride: String?
    var icon: String?
    /// The phone's own Wi-Fi address as the user typed it, normalized; iOS cannot expose it. Display only, never used for matching.
    var enteredMAC: String?
    var known: Bool?
    var firstSeen: Date
    var lastSeen: Date
    var identifiers: [LANIdentifier]
    var lastObserved: LANLastObserved
    /// The primary's id for every member of a link group, nil when not linked.
    var linkID: UUID?
    var keptSeparate: [UUID]
    /// Set once a scan found this record on the phone itself, so the offline Saved list can skip it on another network. Absent in older files.
    var ownPhone: Bool?
    /// The FCC ID the user typed or scanned from the label.
    var fccID: String?
    /// True when the label said "Contains FCC ID".
    var fccIsModule: Bool?

    init(id: UUID = UUID(), userName: String? = nil, notes: String = "", typeOverride: String? = nil,
         icon: String? = nil, enteredMAC: String? = nil, known: Bool? = nil, firstSeen: Date, lastSeen: Date,
         identifiers: [LANIdentifier] = [], lastObserved: LANLastObserved = LANLastObserved(),
         linkID: UUID? = nil, keptSeparate: [UUID] = [], ownPhone: Bool? = nil) {
        self.id = id
        self.userName = userName
        self.notes = notes
        self.typeOverride = typeOverride
        self.icon = icon
        self.enteredMAC = enteredMAC
        self.known = known
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
        self.identifiers = identifiers
        self.lastObserved = lastObserved
        self.linkID = linkID
        self.keptSeparate = keptSeparate
        self.ownPhone = ownPhone
    }

    /// Only the id and dates are required, so files written before later fields existed still decode.
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        firstSeen = try c.decode(Date.self, forKey: .firstSeen)
        lastSeen = try c.decode(Date.self, forKey: .lastSeen)
        userName = try c.decodeIfPresent(String.self, forKey: .userName)
        notes = try c.decodeIfPresent(String.self, forKey: .notes) ?? ""
        typeOverride = try c.decodeIfPresent(String.self, forKey: .typeOverride)
        icon = try c.decodeIfPresent(String.self, forKey: .icon)
        enteredMAC = try c.decodeIfPresent(String.self, forKey: .enteredMAC)
        known = try c.decodeIfPresent(Bool.self, forKey: .known)
        identifiers = try c.decodeIfPresent([LANIdentifier].self, forKey: .identifiers) ?? []
        lastObserved = try c.decodeIfPresent(LANLastObserved.self, forKey: .lastObserved) ?? LANLastObserved()
        // Earlier builds saved a router's catch-all DNS entry ("*.lan") as the name.
        if lastObserved.name?.hasPrefix("*") == true { lastObserved.name = nil }
        linkID = try c.decodeIfPresent(UUID.self, forKey: .linkID)
        keptSeparate = try c.decodeIfPresent([UUID].self, forKey: .keptSeparate) ?? []
        ownPhone = try c.decodeIfPresent(Bool.self, forKey: .ownPhone)
        fccID = try c.decodeIfPresent(String.self, forKey: .fccID)
        fccIsModule = try c.decodeIfPresent(Bool.self, forKey: .fccIsModule)
    }

    /// The user changed something: a name, icon, notes, type, status or link. Edited records are never pruned.
    var isEdited: Bool {
        let named = !(userName?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)
        let noted = !notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        return named || noted || icon != nil || enteredMAC != nil || typeOverride != nil || known != nil || linkID != nil || fccID != nil
    }

    /// A record known only by IP address.
    var isAddressEntry: Bool {
        !identifiers.isEmpty && identifiers.allSatisfy { $0.kind == .ip }
    }
}
