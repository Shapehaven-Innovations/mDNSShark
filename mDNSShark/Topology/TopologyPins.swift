// mDNSShark/Topology/TopologyPins.swift
import Foundation

/// The devices the user pinned to the map: by saved record, or by address on one network for a row without a record.
struct TopologyPins: Equatable {
    static let storageKey = "pinnedDeviceIPs"

    private struct Pin: Codable, Equatable {
        var record: UUID?
        var ip: String?
        var network: LANNetwork?
    }

    private var pins: [Pin]

    /// Older versions stored plain addresses, which may belong to another device by now, so they do not decode and are dropped.
    init(raw: String) {
        pins = (try? JSONDecoder().decode([Pin].self, from: Data(raw.utf8))) ?? []
    }

    var raw: String {
        guard !pins.isEmpty, let data = try? JSONEncoder().encode(pins) else { return "" }
        return String(bytes: data, encoding: .utf8) ?? ""
    }

    var isEmpty: Bool { pins.isEmpty }

    func contains(recordID: UUID?, ip: String, network: LANNetwork?) -> Bool {
        pins.contains { Self.matches($0, recordID, ip, network) }
    }

    /// Without a record or a network there is nothing to tell the device by, so nothing is pinned.
    mutating func toggle(recordID: UUID?, ip: String, network: LANNetwork?) {
        if contains(recordID: recordID, ip: ip, network: network) {
            pins.removeAll { Self.matches($0, recordID, ip, network) }
        } else if let recordID {
            pins.append(Pin(record: recordID))
        } else if let network {
            pins.append(Pin(ip: ip, network: network))
        }
    }

    /// Moves the pins of records that were folded into another one to that record.
    mutating func follow(_ absorbed: [UUID: UUID]) {
        for index in pins.indices { pins[index].record = pins[index].record.map { absorbed[$0] ?? $0 } }
    }

    /// Drops the pins of records that are not in `records`; pins by address stay.
    mutating func keep(records: Set<UUID>) {
        pins.removeAll { $0.record.map { !records.contains($0) } ?? false }
    }

    private static func matches(_ pin: Pin, _ recordID: UUID?, _ ip: String, _ network: LANNetwork?) -> Bool {
        if let record = pin.record { return record == recordID }
        guard let pinnedOn = pin.network, let network else { return false }
        return pin.ip == ip && LANMatcher.compatible(pinnedOn, network)
    }
}
