import Foundation
import NetworkExtension

/// The Wi-Fi network a scan ran on.
struct WiFiNetwork: Codable, Equatable {
    var ssid: String
    /// The access point, kept for display only: it changes between the points of one network.
    var bssid: String?
}

/// Reads the current Wi-Fi name without asking for location, which iOS allows only to an app with a VPN configuration installed.
enum WiFiIdentity {
    static func current(tunnelInstalled: Bool, fetch: () async -> WiFiNetwork? = systemNetwork) async -> WiFiNetwork? {
        guard tunnelInstalled, let wifi = await fetch(), !wifi.ssid.isEmpty else { return nil }
        return wifi
    }

    static func systemNetwork() async -> WiFiNetwork? {
        await withCheckedContinuation { continuation in
            NEHotspotNetwork.fetchCurrent { network in
                continuation.resume(returning: network.map { WiFiNetwork(ssid: $0.ssid, bssid: $0.bssid.isEmpty ? nil : $0.bssid) })
            }
        }
    }
}
