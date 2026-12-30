import Foundation

public struct SSDPDescriptionInfo {
    public let manufacturer: String?
    public let modelName: String?
    public let serialNumber: String?
    /// The device's own short description for end users (UPnP `friendlyName`), plain text, trimmed and capped.
    public let friendlyName: String?
    /// The UPnP type URN, or the maker's own word such as "reef-ato", as received.
    public let deviceType: String?
}

/// Parses the UPnP device-description XML document an SSDP `LOCATION`
/// header points to. Uses `XMLParser` (Foundation, available without any
/// extra dependency) rather than hand-rolled string scanning.
public enum SSDPDeviceDescription {
    public static func parse(_ xml: Data) -> SSDPDescriptionInfo? {
        let delegate = Delegate()
        let parser = XMLParser(data: xml)
        parser.delegate = delegate
        guard parser.parse() else { return nil }
        guard delegate.manufacturer != nil || delegate.modelName != nil || delegate.serialNumber != nil || delegate.friendlyName != nil else {
            return nil
        }
        return SSDPDescriptionInfo(manufacturer: delegate.manufacturer, modelName: delegate.modelName, serialNumber: delegate.serialNumber,
                                   friendlyName: delegate.friendlyName, deviceType: delegate.deviceType)
    }

    private final class Delegate: NSObject, XMLParserDelegate {
        var manufacturer: String?, modelName: String?, serialNumber: String?, friendlyName: String?, deviceType: String?
        private var currentText = ""

        /// Treats a value as plain text only: control characters dropped, whitespace collapsed, capped at 64 characters (UDA 1.1 asks for under 64).
        static func plainText(_ value: String) -> String? {
            let scalars = value.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? " " : String($0) }.joined()
            let collapsed = scalars.split(whereSeparator: { $0 == " " }).joined(separator: " ")
            return collapsed.isEmpty ? nil : String(collapsed.prefix(64))
        }

        func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?, qualifiedName qName: String?, attributes attributeDict: [String: String] = [:]) {
            currentText = ""
        }

        func parser(_ parser: XMLParser, foundCharacters string: String) {
            currentText += string
        }

        func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
            let trimmed = currentText.trimmingCharacters(in: .whitespacesAndNewlines)
            // First-wins: the root <device> is always the first one encountered
            // in document order, so once a field is captured we must not let a
            // later embedded sub-device (deviceList > device, e.g. WANDevice on
            // a router) overwrite it.
            switch elementName {
            case "manufacturer": if manufacturer == nil, let clean = Self.plainText(trimmed) { manufacturer = clean }
            case "modelName": if modelName == nil, !trimmed.isEmpty { modelName = trimmed }
            case "serialNumber": if serialNumber == nil, !trimmed.isEmpty { serialNumber = trimmed }
            case "friendlyName": if friendlyName == nil, let clean = Self.plainText(trimmed) { friendlyName = clean }
            case "deviceType": if deviceType == nil, let clean = Self.plainText(trimmed) { deviceType = clean }
            default: break
            }
        }
    }
}
