import Foundation

/// Parsed identity fields from either a Linksys JNAP (`POST /JNAP/`, JSON) or
/// an HNAP (`POST /HNAP1/`, SOAP/XML) device-info response. Same wire-level
/// idea as `SSDPDescriptionInfo`: the device answering its own vendor API
/// directly, so this is ground-truth tier, not a guess.
public struct JNAPHNAPInfo {
    public let vendorName: String?
    public let modelName: String?
    public let modelDescription: String?
    public let firmwareVersion: String?
    public let leaves: Leaves
}

public enum JNAPHNAPParser {
    /// Parses a JNAP `core/GetDeviceInfo` JSON response body:
    /// `{"result":"OK","output":{"manufacturer":"Linksys","modelNumber":"MX5500","description":"...","firmwareVersion":"..."}}`.
    /// Requires `result == "OK"`: this result is merged as ground truth
    /// (unconditionally overrides weaker sources), so it's worth rejecting
    /// anything the device itself didn't report success on, rather than
    /// accepting any 200 response that happens to contain JSON shaped like
    /// this envelope.
    public static func parseJNAP(_ json: Data) -> JNAPHNAPInfo? {
        guard let leaves = JSONLeaves.read(json), let root = try? JSONSerialization.jsonObject(with: json) as? [String: Any],
              root["result"] as? String == "OK",
              let output = root["output"] as? [String: Any] else {
            return nil
        }
        let vendorName = output["manufacturer"] as? String
        let modelName = output["modelNumber"] as? String
        let modelDescription = output["description"] as? String
        let firmwareVersion = output["firmwareVersion"] as? String
        guard vendorName != nil || modelName != nil || modelDescription != nil || firmwareVersion != nil else {
            return nil
        }
        return JNAPHNAPInfo(vendorName: vendorName, modelName: modelName, modelDescription: modelDescription, firmwareVersion: firmwareVersion, leaves: leaves)
    }

    /// Parses an HNAP `GetDeviceSettings` SOAP/XML response body. Field names
    /// vary a little across vendors, so this looks for the common ones seen
    /// in the wild (`VendorName`/`ModelName`/`ModelDescription`/
    /// `FirmwareVersion`). Deliberately does NOT fall back to `DeviceName`:
    /// that field is the user-editable host name ("Living Room"), not a
    /// model, and this result is merged as ground truth so a wrong value
    /// there would silently override real data. Requires
    /// `GetDeviceSettingsResult == "OK"`, same reasoning as JNAP's `result`
    /// check.
    public static func parseHNAP(_ xml: Data) -> JNAPHNAPInfo? {
        let leaves = XMLLeaves.read(xml)
        guard first("GetDeviceSettingsResult", in: leaves) == "OK" else { return nil }
        let info = JNAPHNAPInfo(vendorName: first("VendorName", in: leaves), modelName: first("ModelName", in: leaves),
                                modelDescription: first("ModelDescription", in: leaves), firmwareVersion: first("FirmwareVersion", in: leaves), leaves: leaves)
        return (info.vendorName ?? info.modelName ?? info.modelDescription ?? info.firmwareVersion) == nil ? nil : info
    }

    /// The result a router gave instead of its device information, as received. Nil when the reply is none or a success.
    public static func refusal(_ body: Data) -> String? {
        let json = (try? JSONSerialization.jsonObject(with: body) as? [String: Any]).map { $0["result"] as? String }
        let result = json ?? first("GetDeviceSettingsResult", in: XMLLeaves.read(body))
        return result == "OK" ? nil : result
    }

    /// The first one wins, so an unrelated element of the same name further down changes nothing.
    private static func first(_ name: String, in leaves: Leaves) -> String? { leaves.kept.first { $0.name == name && !$0.value.isEmpty }?.value }
}
