// mDNSShark/Scanner/ARPRows.swift
import DeviceFingerprint
import Foundation

/// Finds the devices that answered ARP and nothing else, from one read of the system's ARP table.
enum ARPRows {
    struct Plan: Equatable {
        /// Addresses that get a row of their own, in address order.
        var rows: [String] = []
        /// Further addresses of a device, by the address it is listed under.
        var extraAddresses: [String: [String]] = [:]
        /// Assumed addresses, such as a silent router's, that did answer ARP.
        var confirmed: [String] = []
        /// True when something answers ARP for nearly every address, so an answer does not show a device.
        var answersForAll = false
    }

    /// From this many swept addresses without a row, and this share of them answering, the answers are not taken as devices.
    private static let minimumForAll = 20, shareForAll = 0.9

    /// `listed` holds every address that has a row, `assumed` those among them that are only a guess.
    static func plan(entries: [ARPTableEntry], listed: Set<String>, assumed: Set<String> = [], swept: Set<String>,
                     subnet: LocalInterfaces.IPv4Subnet?, own: Set<String>, scanStart: Date, maxAge: Int) -> Plan {
        func isHostAddress(_ ip: String) -> Bool {
            guard let subnet else { return swept.contains(ip) }
            guard let value = LocalInterfaces.ipv4Value(ip), subnet.contains(value) else { return false }
            guard subnet.prefixLength < 31 else { return true }
            let hostMask = UInt32.max >> UInt32(subnet.prefixLength), host = value & hostMask
            return host != 0 && host != hostMask
        }
        var macByIP: [String: String] = [:], proven = Set<String>()
        for entry in entries where !own.contains(entry.ipAddress) && isHostAddress(entry.ipAddress) {
            macByIP[entry.ipAddress] = entry.macAddress.flatMap(LANMatcher.normalizeMAC)
            if entry.provesReply(since: scanStart, maxAge: maxAge) { proven.insert(entry.ipAddress) }
        }
        let unlisted = proven.subtracting(listed)
        let addressesByMAC = Dictionary(grouping: macByIP.keys.filter { listed.contains($0) || unlisted.contains($0) }.sorted(by: NetworkScanner.isAddressOrdered)) { macByIP[$0] ?? "" }
        func sharing(_ ip: String) -> [String] { macByIP[ip].flatMap { addressesByMAC[$0] } ?? [] }

        var plan = Plan()
        // A MAC that only one address has is a device of its own, whatever else answers here.
        let doubtful = unlisted.filter { macByIP[$0] == nil || sharing($0).count > 1 }
        let open = swept.subtracting(listed).subtracting(own).filter(isHostAddress)
        plan.answersForAll = open.count >= minimumForAll && Double(doubtful.intersection(open).count) >= Double(open.count) * shareForAll
        plan.confirmed = plan.answersForAll ? [] : assumed.intersection(proven).sorted(by: NetworkScanner.isAddressOrdered)
        let wanted = plan.answersForAll ? unlisted.subtracting(doubtful) : unlisted
        for ip in wanted.sorted(by: NetworkScanner.isAddressOrdered) {
            let group = sharing(ip), owners = group.filter(listed.contains)
            // Several listed devices behind one MAC are behind a repeater, so the MAC does not say whose address this is.
            if let owner = owners.count == 1 ? owners.first : owners.isEmpty ? group.first : nil, owner != ip {
                plan.extraAddresses[owner, default: []].append(ip)
            } else { plan.rows.append(ip) }
        }
        return plan
    }
}
