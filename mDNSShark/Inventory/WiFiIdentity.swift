import Foundation
import NetworkExtension

/// How a Wi-Fi network is protected, as iOS reports it; iOS does not say which WPA version is in use.
enum WiFiSecurity: String, Codable {
    case open, wep, personal, enterprise

    init?(_ type: NEHotspotNetworkSecurityType) {
        switch type {
        case .open:       self = .open
        case .WEP:        self = .wep
        case .personal:   self = .personal
        case .enterprise: self = .enterprise
        default:          return nil
        }
    }

    var label: String {
        switch self {
        case .open:       return "Open (no password)"
        case .wep:        return "WEP"
        case .personal:   return "WPA/WPA2/WPA3 Personal"
        case .enterprise: return "WPA/WPA2/WPA3 Enterprise"
        }
    }
}

/// The Wi-Fi network a scan ran on.
struct WiFiNetwork: Codable, Equatable {
    var ssid: String
    /// The access point, kept for display only: it changes between the points of one network.
    var bssid: String?
    var security: WiFiSecurity?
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
                continuation.resume(returning: network.map { WiFiNetwork(ssid: $0.ssid, bssid: $0.bssid.isEmpty ? nil : $0.bssid, security: WiFiSecurity($0.securityType)) })
            }
        }
    }
}
