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
