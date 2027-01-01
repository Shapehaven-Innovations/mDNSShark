import Foundation

public struct SSDPDescriptionInfo {
    public let manufacturer: String?
    public let modelName: String?
    public let serialNumber: String?
    /// The device's own short description for end users (UPnP `friendlyName`), as plain text.
    public let friendlyName: String?
    /// The UPnP type URN, or the maker's own word such as "reef-ato", as received.
    public let deviceType: String?
    /// Everything the description holds.
    public let leaves: Leaves
    /// The values of each device in it: the root device first, then the ones embedded in it.
    public var devices: [[Leaf]]
    /// Values that stand beside the devices.
    public var others: [Leaf]
}

/// Parses the UPnP device-description XML document an SSDP `LOCATION` header points to.
public enum SSDPDeviceDescription {
    /// Nil when the reply holds no value at all or is a web page.
    public static func parse(_ xml: Data) -> SSDPDescriptionInfo? {
        let leaves = XMLLeaves.read(xml)
        guard let top = leaves.kept.first?.path.first, top.lowercased() != "html" else { return nil }
        var order: [[String]] = [], members: [[String]: [Leaf]] = [:], others: [Leaf] = []
        for leaf in leaves.kept {
            // An embedded device can end before the root device has a value, so every device on the way counts.
            let devices = leaf.path.indices.dropLast().filter { Leaf.name(leaf.path[$0]) == "device" }.map { Array(leaf.path[...$0]) }
            for device in devices where members[device] == nil { order.append(device); members[device] = [] }
            if let device = devices.last { members[device]?.append(leaf) } else { others.append(leaf) }
        }
        let devices = order.compactMap { members[$0] }
        // The root device's value wins, and an embedded one counts only when the root has none.
        let ordered = devices.flatMap { $0 } + others
        func first(_ name: String) -> String? { ordered.lazy.filter { $0.name == name }.compactMap { plainText($0.value) }.first }
        return SSDPDescriptionInfo(manufacturer: first("manufacturer"), modelName: first("modelName"), serialNumber: first("serialNumber"),
                                   friendlyName: first("friendlyName"), deviceType: first("deviceType"), leaves: leaves, devices: devices, others: others)
    }

    /// Control characters dropped and whitespace collapsed. A name longer than any fact is cut like one.
    private static func plainText(_ value: String) -> String? {
        let scalars = value.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? " " : String($0) }.joined()
        let collapsed = scalars.split(whereSeparator: { $0 == " " }).joined(separator: " ")
        return collapsed.isEmpty ? nil : String(collapsed.prefix(DeviceFact.maxValueLength))
    }
}
