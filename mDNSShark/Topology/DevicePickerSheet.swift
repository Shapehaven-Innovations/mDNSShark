// mDNSShark/Topology/DevicePickerSheet.swift
import SwiftUI

struct DevicePickerSheet: View {
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    @EnvironmentObject private var lanInventory: LANInventory
    @AppStorage(NameEnding.settingKey) private var showsNameEndings = NameEnding.settingDefault
    @Binding var pinsRaw: String
    let allDevices: [DiscoveredDevice]
    let findings: [SecurityFinding]

    @Environment(\.presentationMode) private var presentationMode
    @State private var searchText = ""

    private var pins: TopologyPins { TopologyPins(raw: pinsRaw) }
    private var network: LANNetwork? { lanInventory.network(forCIDR: scanVM.networkCIDR) }

    private var pinnedIDs: Set<UUID> {
        let pins = pins, network = network
        return Set(allDevices.filter {
            pins.contains(recordID: lanInventory.recordID(forRow: $0.id), ip: $0.ipAddress, network: network)
        }.map(\.id))
    }

    private func rank(_ d: DiscoveredDevice) -> Int {
        if d.isGateway { return 0 }
        let worst = findings.filter { $0.deviceID == d.id }.worstDeviceSeverity
        if worst == .critical { return 1 }
        if worst == .warning  { return 2 }
        switch d.shownType {
        case .phone, .tablet, .watch, .apple: return 3
        case .tv:       return 4
        case .printer:  return 5
        case .camera:   return 6
        case .computer, .audio, .smartHome, .nas, .paymentTerminal: return 6
        default:        return 7
        }
    }

    private func sortedDevices(pinnedIDs: Set<UUID>) -> [DiscoveredDevice] {
        let pinned    = allDevices.filter {  pinnedIDs.contains($0.id) }
        let nonPinned = allDevices.filter { !pinnedIDs.contains($0.id) }
        let sorted    = nonPinned.sorted { a, b in
            let ra = rank(a), rb = rank(b)
            return ra != rb ? ra < rb : NetworkScanner.isAddressOrdered(a.ipAddress, before: b.ipAddress)
        }
        return pinned + sorted
    }

    /// Devices whose shown name, saved name, raw network name or address contains the query.
    static func search(_ devices: [DiscoveredDevice], query: String) -> [DiscoveredDevice] {
        guard !query.isEmpty else { return devices }
        let q = query.lowercased()
        return devices.filter { device in
            [device.listName, device.shownName, device.hostname, device.ipAddress].contains { $0.lowercased().contains(q) }
        }
    }

    private func toggle(_ device: DiscoveredDevice) {
        var pins = pins
        pins.toggle(recordID: lanInventory.recordID(forRow: device.id), ip: device.ipAddress, network: network)
        pinsRaw = pins.raw
    }

    var body: some View {
        let pinnedIDs = self.pinnedIDs
        NavigationStack {
            VStack(spacing: 0) {
                HStack {
                    Image(systemName: "magnifyingglass").foregroundColor(.secondary)
                    TextField("Filter by name or IP", text: $searchText)
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                }
                .padding(10)
                .boxSurface()
                .padding(.horizontal)
                .padding(.vertical, 8)

                if !pins.isEmpty {
                    HStack {
                        Spacer()
                        Button { pinsRaw = "" } label: { Text("Clear All").font(.subheadline).tapTarget() }
                            .foregroundColor(AppColors.criticalText)
                    }
                    .padding(.horizontal)
                    .padding(.bottom, 6)
                }

                List {
                    BoxRows(items: Self.search(sortedDevices(pinnedIDs: pinnedIDs), query: searchText)) { device in
                        Button { toggle(device) } label: {
                            HStack(spacing: 12) {
                                Image(systemName: device.shownIcon)
                                    .font(.body)
                                    .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                    .frame(width: 30)
                                    .foregroundColor(SecurityStatus.of(findings: findings.filter { $0.deviceID == device.id }, coverage: device.probeCoverage).color)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(device.listName(showsEnding: showsNameEndings))
                                        .font(.body.weight(.medium))
                                        .foregroundColor(.primary)
                                    let line = [device.listName == device.ipAddress ? nil : device.ipAddress, device.typeText].compactMap { $0 }.joined(separator: " · ")
                                    if !line.isEmpty { Text(line).font(.body).foregroundColor(.secondary) }
                                }
                                Spacer()
                                if pinnedIDs.contains(device.id) {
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
                .boxList()
            }
            .background(Color(.systemGroupedBackground))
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
