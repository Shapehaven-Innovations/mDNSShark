// mDNSShark/Devices/NeighbourTable.swift
import Darwin
import DeviceFingerprint
import Foundation

/// One read of the system's ARP and IPv6 neighbour tables, for the Addresses card.
struct NeighbourTable: Sendable {
    var ipv4: [ARPTableEntry] = []
    var ipv6: [ARPTableEntry] = []
    var maxAge = ARPTableEntry.defaultMaxAge
    var interfaceName: @Sendable (Int) -> String? = { index in
        var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        return if_indextoname(UInt32(index), &name) == nil ? nil : String(cString: name)
    }

    /// The interface and the time of the last ARP reply, one line per entry. An entry that got no reply gives none.
    func arpLines(for addresses: [String]) -> [String] {
        ipv4.filter { $0.hasLinkAddress && addresses.contains($0.ipAddress) }.map { entry in
            let interface = interfaceName(entry.interfaceIndex) ?? "interface \(entry.interfaceIndex)"
            guard entry.expires > 0 else { return "\(interface), permanent" }
            let answered = Date(timeIntervalSince1970: Double(entry.expires) - Double(maxAge))
            // The system can keep an entry long after it expired, so an older reply also names its day.
            let day: Date.FormatStyle.DateStyle = Calendar.current.isDateInToday(answered) ? .omitted : .abbreviated
            return "\(interface), answered \(answered.formatted(date: day, time: .shortened))"
        }
    }

    /// IPv6 neighbours whose visible MAC is this device's, without the addresses already `known`.
    func ipv6Addresses(mac: String?, known: [String]) -> [String] {
        guard let mac = mac.flatMap(LANMatcher.normalizeMAC) else { return [] }
        let known = Set(known.map(LocalInterfaces.canonicalKey))
        return Set(ipv6.filter { $0.macAddress.flatMap(LANMatcher.normalizeMAC) == mac }.map(\.ipAddress))
            .filter { !known.contains(LocalInterfaces.canonicalKey($0)) }.sorted(by: NetworkScanner.isAddressOrdered)
    }
}
