import Foundation
import DeviceFingerprint

/// Finds the device on the network that is the same one as a Bluetooth row. Only an identity both sides send counts, never a near address, a maker or a name.
enum BLELANLink {
    struct Match: Equatable {
        var device: DiscoveredDevice
        /// What the two share.
        var reason: String

        var text: String { "\(device.shownName) (\(reason))" }
    }

    /// Nil unless exactly one device and exactly one Bluetooth row have the identity, and all identities agree.
    static func match(_ p: BLEPeripheral, peripherals: [BLEPeripheral], devices: [DiscoveredDevice]) -> Match? {
        var found: Match?
        for identity in p.parsed.frameIdentities {
            guard let key = key(identity), peripherals.count(where: { $0.parsed.frameIdentities.contains { Self.key($0) == key } }) == 1 else { continue }
            let same = devices.filter { keys($0).contains(key) }
            guard !same.isEmpty else { continue }
            guard same.count == 1, found.map({ $0.device.id == same[0].id }) ?? true else { return nil }
            found = found ?? Match(device: same[0], reason: identity.kind == .homeKitID ? "same HomeKit ID" : "same address")
        }
        return found
    }

    /// A listed device that has an address an NFC tag holds.
    enum AddressMatch: Identifiable {
        case device(DiscoveredDevice)
        case peripheral(BLEPeripheral, reason: String)

        var id: UUID {
            switch self {
            case .device(let device): device.id
            case .peripheral(let p, _): p.id
            }
        }
        var name: String {
            switch self {
            case .device(let device): device.shownName
            case .peripheral(let p, _): p.displayName
            }
        }
        var reason: String {
            switch self {
            case .device: "LAN, same address"
            case .peripheral(_, let reason): reason
            }
        }
    }

    /// At most one network device and one Bluetooth row; an address that two of a kind have names neither.
    static func matches(addresses: [String], peripherals: [BLEPeripheral], devices: [DiscoveredDevice]) -> [AddressMatch] {
        let wanted = Set(addresses.compactMap(globalAddress))
        guard !wanted.isEmpty else { return [] }
        let same = devices.filter { !keys($0).isDisjoint(with: wanted.map { .address($0) }) }
        let rows = peripherals.compactMap { p -> AddressMatch? in
            if p.parsed.frameIdentities.contains(where: { $0.kind == .hardwareAddress && globalAddress($0.value).map(wanted.contains) == true }) {
                return .peripheral(p, reason: "Bluetooth, same address")
            }
            // Apple does not document the start of an audio route as an address.
            let routes = p.system.compactMap { $0.uid.map { String($0.prefix(17)) } }.filter { $0.count(where: { $0 == ":" }) == 5 }
            return routes.contains { globalAddress($0).map(wanted.contains) == true } ? .peripheral(p, reason: "Bluetooth, same address as the audio route") : nil
        }
        return (same.count == 1 ? [.device(same[0])] : []) + (rows.count == 1 ? rows : [])
    }

    private enum Key: Hashable { case address(String), homeKit(String) }

    private static func key(_ identity: BLEFrameIdentity) -> Key? {
        identity.kind == .homeKitID ? .homeKit(identity.value.lowercased()) : globalAddress(identity.value).map { .address($0) }
    }

    /// The address in one form, nil when it is no maker's: two devices may use the same local address.
    static func globalAddress(_ raw: String) -> String? {
        LANMatcher.normalizeMAC(raw).flatMap { LANMatcher.isLocallyAdministered($0) ? nil : $0 }
    }

    private static func keys(_ device: DiscoveredDevice) -> Set<Key> {
        var addresses = [device.macAddress].compactMap { $0 } + device.macs.map(\.value)
        var keys: Set<Key> = []
        for service in device.bonjourServices {
            switch service.serviceType {
            // Accessories on Thread announce themselves over UDP.
            case "_hap._tcp", "_hap._udp":
                if let id = service.txtRecords.first(where: { $0.key.lowercased() == "id" })?.value { keys.insert(.homeKit(id.lowercased())) }
            // A Shelly has its address in its name: "shellyplus1-00005e005330".
            case "_shelly._tcp": addresses += ([service.serviceName, device.hostname] + device.otherNames).compactMap(addressInName)
            default: break
            }
        }
        return keys.union(addresses.compactMap(globalAddress).map { .address($0) })
    }

    private static func addressInName(_ name: String) -> String? {
        let label = name.prefix { $0 != "." }
        guard let dash = label.lastIndex(of: "-") else { return nil }
        let digits = label[label.index(after: dash)...]
        return digits.count == 12 && digits.allSatisfy(\.isHexDigit) ? String(digits) : nil
    }
}
