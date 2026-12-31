// mDNSShark/Topology/NetworksSheet.swift
import SwiftUI

/// This phone's own networks and gateways, then the devices that sit outside them, all as literal values.
struct NetworksSheet: View {
    @EnvironmentObject var scanVM: NetworkScanViewModel
    @AppStorage(NameEnding.settingKey) private var showsNameEndings = NameEnding.settingDefault
    @Environment(\.dismiss) private var dismiss

    private var offNetwork: [DiscoveredDevice] { scanVM.devices.filter { $0.isOnLocalSubnet == false } }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    TitledCard(title: "This phone") {
                        VStack(alignment: .leading, spacing: 6) {
                            lines("Networks", scanVM.ownSubnetCIDRs)
                            lines("Gateways", scanVM.gatewaysIPv4)
                            if let wifi = scanVM.wifiThisScan {
                                DetailRow(label: "Wi-Fi", value: wifi.ssid, selectable: true)
                                DetailRow(label: "Wi-Fi security", value: wifi.security?.label ?? "Unknown")
                            } else if !scanVM.isScanning {
                                Text("Wi-Fi name and security need a scan on Wi-Fi and packet capture set up once, which iOS requires.")
                                    .font(.subheadline).foregroundColor(.secondary)
                            }
                        }
                    }
                    TitledCard(title: "Devices outside this phone's network") {
                        VStack(alignment: .leading, spacing: 10) {
                            if offNetwork.isEmpty {
                                Text("None found").font(.subheadline).foregroundColor(.secondary)
                            }
                            ForEach(offNetwork) { device in
                                NavigationLink(destination: DeviceDetailView(device: device)) {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(verbatim: device.ipAddress).font(.subheadline.weight(.semibold))
                                        Text(verbatim: device.listName(showsEnding: showsNameEndings)).font(.caption).foregroundColor(.secondary)
                                        if device.saved?.name != nil, device.hostname != device.ipAddress {
                                            Text(verbatim: device.hostname).font(.caption2).foregroundColor(.secondary)
                                        }
                                        ForEach(device.networkNote(ownCIDRs: scanVM.ownSubnetCIDRs).dropFirst(), id: \.self) { line in
                                            Text(verbatim: line).font(.caption).foregroundColor(.secondary)
                                        }
                                    }
                                    .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                if device.id != offNetwork.last?.id { Divider() }
                            }
                        }
                    }
                }
                .padding()
            }
            .detailScreen("Networks")
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }

    private func lines(_ label: String, _ values: [String]) -> some View {
        DetailRow(label: label, value: values.isEmpty ? "Unknown" : values.joined(separator: ", "), selectable: true)
    }
}
