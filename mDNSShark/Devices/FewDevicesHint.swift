// mDNSShark/Devices/FewDevicesHint.swift
import SwiftUI

/// Decides when the Devices list says that a scan found little, and why that can happen.
enum FewDevicesHint {
    static let text = "Few devices found. Guest networks and some routers stop devices from seeing each other. Try your main Wi-Fi."

    /// The state of the last LAN scan.
    struct Scan {
        var isScanning: Bool
        /// False before the first scan and after a cancelled one.
        var completed: Bool
        /// A shortened scan may miss devices, so it says nothing about the network.
        var isShort: Bool
        var permission: LocalNetworkPermissionGate.Decision?
        var isDenied: Bool
        var isOnWiFi: Bool
    }

    /// `devices` are this scan's rows, never saved ones. A service without an address still means another device was heard.
    static func shows(scan: Scan, devices: [DiscoveredDevice], ownKeys: Set<String>, unattachedServices: Int) -> Bool {
        guard scan.completed, !scan.isScanning, !scan.isShort, scan.permission == .granted, !scan.isDenied, scan.isOnWiFi,
              unattachedServices == 0 else { return false }
        return devices.allSatisfy { $0.isGateway || $0.isOwnPhone(ownKeys: ownKeys) }
    }
}

extension NetworkScanViewModel {
    var showsFewDevicesHint: Bool {
        FewDevicesHint.shows(scan: .init(isScanning: isScanning, completed: scanner.lastScanCompleted, isShort: isShortScan,
                                         permission: scanPermissionDecision, isDenied: isLocalNetworkDenied,
                                         isOnWiFi: currentOwnAddresses().isOnWiFi),
                             devices: devices, ownKeys: ownAddressMatchKeys, unattachedServices: unattachedServices.count)
    }
}

/// A quiet note under the network line.
struct FewDevicesNote: View {
    var body: some View {
        Label {
            Text(FewDevicesHint.text).fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "info.circle").accessibilityHidden(true)
        }
        .font(.rowText)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, Box.inset)
        .accessibilityElement(children: .combine)
    }
}
