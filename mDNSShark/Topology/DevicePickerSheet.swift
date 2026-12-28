// mDNSShark/Topology/DevicePickerSheet.swift
import SwiftUI

struct DevicePickerSheet: View {
    @Binding var pinnedIPsRaw: String
    let allDevices: [DiscoveredDevice]
    let findings: [SecurityFinding]

    @Environment(\.presentationMode) private var presentationMode
    @State private var searchText = ""

    private var pinnedIPs: Set<String> {
        Set(pinnedIPsRaw.split(separator: ",").map(String.init).filter { !$0.isEmpty })
    }

    private func rank(_ d: DiscoveredDevice) -> Int {
        if d.isGateway { return 0 }
        let worst = findings.filter { $0.deviceID == d.id }.worstDeviceSeverity
        if worst == .critical { return 1 }
        if worst == .warning  { return 2 }
        switch d.shownType {
        case .phone, .apple: return 3
        case .tv:       return 4
        case .printer:  return 5
        case .camera:   return 6
        case .computer, .audio, .smartHome, .nas: return 6
        default:        return 7
        }
    }

    private var sortedDevices: [DiscoveredDevice] {
        let pinned    = allDevices.filter {  pinnedIPs.contains($0.ipAddress) }
        let nonPinned = allDevices.filter { !pinnedIPs.contains($0.ipAddress) }
        let sorted    = nonPinned.sorted { a, b in
            let ra = rank(a), rb = rank(b)
            return ra != rb ? ra < rb : a.ipAddress < b.ipAddress
        }
        return pinned + sorted
    }

    private var filteredDevices: [DiscoveredDevice] { Self.search(sortedDevices, query: searchText) }

    /// Devices whose saved name, raw network name or address contains the query.
    static func search(_ devices: [DiscoveredDevice], query: String) -> [DiscoveredDevice] {
        guard !query.isEmpty else { return devices }
        let q = query.lowercased()
        return devices.filter {
            $0.shownName.lowercased().contains(q) || $0.hostname.lowercased().contains(q) || $0.ipAddress.lowercased().contains(q)
        }
    }

    private func toggle(_ ip: String) {
        var ips = pinnedIPs
        if ips.contains(ip) { ips.remove(ip) } else { ips.insert(ip) }
        pinnedIPsRaw = ips.joined(separator: ",")
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                HStack {
                    Image(systemName: "magnifyingglass").foregroundColor(.secondary)
                    TextField("Filter by name or IP", text: $searchText)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                }
                .padding(10)
                .background(Color(.secondarySystemBackground))
                .cornerRadius(10)
                .padding(.horizontal)
                .padding(.vertical, 8)

                if !pinnedIPsRaw.isEmpty {
                    HStack {
                        Spacer()
                        Button { pinnedIPsRaw = "" } label: { Text("Clear All").font(.subheadline).tapTarget() }
                            .foregroundColor(AppColors.criticalText)
                    }
                    .padding(.horizontal)
                    .padding(.bottom, 6)
                }

                List(filteredDevices) { device in
                    Button { toggle(device.ipAddress) } label: {
                        HStack(spacing: 12) {
                            Image(systemName: device.shownIcon)
                                .font(.body)
                                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                .frame(width: 30)
                                .foregroundColor(SecurityStatus.of(findings: findings.filter { $0.deviceID == device.id }, coverage: device.probeCoverage).color)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(device.shownName)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundColor(.primary)
                                Text(device.shownName == device.ipAddress ? device.shownType.label : "\(device.ipAddress) · \(device.shownType.label)")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                            if pinnedIPs.contains(device.ipAddress) {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundColor(AppColors.secure)
                                    .accessibilityLabel("Pinned")
                            }
                        }
                        .frame(minHeight: 44)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            }
            .navigationTitle("Pin Devices")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Done") { presentationMode.wrappedValue.dismiss() }
                }
            }
        }
    }
}
