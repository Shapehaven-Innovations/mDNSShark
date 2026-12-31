import Foundation

/// Everything a device said that can name its operating system, gathered again in every scan.
public struct OSEvidence {
    public struct Service {
        public let type: String
        public let name: String
        public let txt: [String: String]
        public init(type: String, name: String, txt: [String: String]) { (self.type, self.name, self.txt) = (type, name, txt) }
    }

    public var manufacturer: String?
    public var services: [Service]
    /// SSDP and HTTP `Server` headers.
    public var serverHeaders: [String]
    /// Names the device gives itself besides its host name, for example the UPnP name.
    public var productNames: [String]
    public var hostNames: [String]

    public init(manufacturer: String? = nil, services: [Service] = [], serverHeaders: [String] = [], productNames: [String] = [], hostNames: [String] = []) {
        (self.manufacturer, self.services, self.serverHeaders) = (manufacturer, services, serverHeaders)
        (self.productNames, self.hostNames) = (productNames, hostNames)
    }
}

public enum OSInference {
    /// The most specific answer the evidence supports, nil when it supports none. A version is given only when the device sent it.
    public static func os(for e: OSEvidence) -> String? {
        appleModel(e) ?? platform(e) ?? header(e) ?? e.hostNames.lazy.compactMap { HostNameHint($0)?.os }.first ?? genericHeader(e)
    }

    /// Only AirPlay and RAOP models of an Apple device count: file servers advertise made-up Mac models elsewhere.
    private static func appleModel(_ e: OSEvidence) -> String? {
        guard e.manufacturer?.contains("Apple") == true else { return nil }
        let receivers = e.services.filter { ["_airplay._tcp", "_raop._tcp"].contains(type($0)) }
        for model in receivers.compactMap({ $0.txt["model"] ?? $0.txt["am"] }) {
            guard let name = appleSystem(model: model) else { continue }
            if let version = receivers.lazy.compactMap({ $0.txt["osvers"] }).first(where: isVersion) { return "\(name) \(version)" }
            return "\(name) (likely)"
        }
        return nil
    }

    /// The system an Apple model runs. Other makers' receivers and open source ones pose as the first three Apple TVs, so those give nil.
    static func appleSystem(model: String) -> String? {
        if ["AppleTV1,", "AppleTV2,", "AppleTV3,"].contains(where: { model.hasPrefix($0) }) { return nil }
        return appleSystems.first { model.hasPrefix($0.prefix) }?.os
    }

    private static let appleSystems: [(prefix: String, os: String)] = [
        ("iPhone", "iOS"), ("iPad", "iPadOS"), ("iPod", "iOS"), ("iMac", "macOS"), ("Mac", "macOS"), ("AppleTV", "tvOS"),
        ("AudioAccessory", "HomePod software"), ("Watch", "watchOS"), ("RealityDevice", "visionOS")
    ]

    /// Services and product names that belong to one platform.
    private static func platform(_ e: OSEvidence) -> String? {
        let types = Set(e.services.map(type))
        let names = e.productNames + e.services.map(\.name) + e.services.compactMap { $0.txt["fn"] }
        if names.contains(where: { $0.contains("webOS TV") }) { return "webOS (LG, Linux-based, likely)" }
        if e.manufacturer?.lowercased().hasPrefix("samsung") == true, (names + e.hostNames).contains(where: TVHint.isTV) { return "Tizen (Samsung, likely)" }
        if types.contains("_androidtvremote2._tcp") { return "Android TV or Google TV (likely)" }
        if types.contains("_amzn-wplay._tcp") { return "Fire OS or Vega OS (likely)" }
        if types.contains("_samsungmsf._tcp") { return "Tizen (Samsung, likely)" }
        if let esp = e.services.first(where: { type($0) == "_esphomelib._tcp" }) {
            return esp.txt["version"].flatMap { isVersion($0) ? "ESPHome \($0)" : nil } ?? "ESPHome"
        }
        if types.contains("_wled._tcp") { return "WLED" }
        if types.contains("_shelly._tcp") { return "Shelly firmware (likely)" }
        return nil
    }

    /// `Server` headers that name a system, with the version as sent.
    private static func header(_ e: OSEvidence) -> String? {
        for header in e.serverHeaders {
            let lower = header.lowercased()
            if lower.contains("openwrt") { return named("OpenWrt", after: "openwrt/", in: header) }
            if lower.contains("roku/") { return named("Roku OS", after: "roku/", in: header) }
            if lower.contains("fritz!box") { return "FRITZ!OS (likely)" }
            if lower.contains("microsoft-windows") || lower.contains("microsoft-httpapi") || lower.contains("microsoft-iis") { return "Windows (likely)" }
            // Makers leave an old example version here, so it is not repeated.
            if lower.hasPrefix("android/") { return "Android (likely)" }
        }
        return nil
    }

    private static func genericHeader(_ e: OSEvidence) -> String? {
        for header in e.serverHeaders {
            let lower = header.lowercased()
            if lower.contains("freebsd") { return "FreeBSD (likely)" }
            if lower.hasPrefix("linux/") { return named("Linux", after: "linux/", in: header) }
            if lower.contains("linux") { return "Linux (embedded, likely)" }
        }
        return nil
    }

    /// The name with the version that follows `marker`, or marked likely when no version follows.
    private static func named(_ name: String, after marker: String, in header: String) -> String {
        guard let range = header.range(of: marker, options: .caseInsensitive) else { return "\(name) (likely)" }
        let version = header[range.upperBound...].prefix { !$0.isWhitespace && $0 != "," && $0 != ";" }
        return isVersion(String(version)) ? "\(name) \(version)" : "\(name) (likely)"
    }

    /// Short and starting with a digit, so odd text from a device is never shown as a version.
    static func isVersion(_ text: String) -> Bool {
        text.count <= 40 && text.first?.isASCII == true && text.first?.isNumber == true
            && text.unicodeScalars.allSatisfy { $0.isASCII && $0.value > 0x20 && $0.value < 0x7F }
    }

    private static func type(_ service: OSEvidence.Service) -> String {
        service.type.hasSuffix(".") ? String(service.type.dropLast()) : service.type
    }
}
