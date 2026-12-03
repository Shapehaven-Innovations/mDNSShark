// mDNSShark/Devices/DeviceDetailView.swift
import SwiftUI
import DeviceFingerprint

struct DeviceDetailView: View {
    @EnvironmentObject var scanVM: NetworkScanViewModel
    @EnvironmentObject var securityVM: SecurityViewModel
    @EnvironmentObject var lanInventory: LANInventory
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    // Navigation-time snapshot. Only a fallback; see `device` below.
    private let snapshot: DiscoveredDevice
    @State private var confirmingProbe = false
    @State private var editing = false
    @State private var draft = LANEdit()
    @State private var editError: String?
    @State private var confirmingForget = false

    /// Set for a saved device that is not in the scan: the screen then shows only its saved record.
    private let savedRecordID: UUID?

    init(device: DiscoveredDevice) {
        snapshot = device
        savedRecordID = nil
    }

    init(savedRecordID: UUID) {
        snapshot = DiscoveredDevice(hostname: "", ipAddress: "")
        self.savedRecordID = savedRecordID
    }

    /// The live row for this device, re-read from the scan and security view models on every
    /// body evaluation, with the current security findings applied.
    ///
    /// Reading the view models here (rather than rendering whatever value
    /// the parent passed in) is what keeps an already-pushed detail
    /// screen updating as enrichment streams in. `@EnvironmentObject`
    /// registers a dependency on each object's `objectWillChange`, so any
    /// devices/findings mutation re-runs this body. A parent-supplied
    /// value alone cannot: SwiftUI decides whether to re-run a child's
    /// body by comparing the old and new view values field-by-field using
    /// each field's `Equatable`, and `DiscoveredDevice ==` compares only
    /// `id`, so a fresh copy carrying a newly-discovered MAC/manufacturer/
    /// OS diffs as "unchanged" and is silently dropped, leaving the screen
    /// stuck on "Unknown". The snapshot is used only if the row has since
    /// left the live list.
    private var device: DiscoveredDevice {
        var live = scanVM.devices.first { $0.id == snapshot.id } ?? snapshot
        live.securityFindings = securityVM.findings.filter { $0.deviceID == snapshot.id }
        return live
    }

    var body: some View {
        if let savedRecordID {
            savedOnlyBody(lanInventory.records.first { $0.id == savedRecordID })
        } else {
            liveBody
        }
    }

    // MARK: saved-only mode

    /// A saved device that is not in the scan: the header, the Saved card and the last seen values, nothing live.
    private func savedOnlyBody(_ record: LANRecord?) -> some View {
        let when: (Date) -> String = { $0.formatted(date: .abbreviated, time: .shortened) }
        let titles: [LANIdentifierKind: String] = [.mac: "MAC address", .host: "Host name", .ip: "IP address"]
        return ScrollView {
            VStack(spacing: 16) {
                HStack {
                    Button { dismiss() } label: { Label("Back", systemImage: "chevron.left") }
                    Spacer()
                }
                if let record {
                    CardView {
                        VStack(alignment: .leading, spacing: 12) {
                            HStack(spacing: 16) {
                                Image(systemName: record.offlineIcon).font(.system(size: 40)).foregroundColor(AppColors.info)
                                    .opacity(LANSavedRowView.dimmedIconOpacity)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(verbatim: record.offlineTitle).font(.title2.bold())
                                    if let host = record.offlineRawHost {
                                        Text(verbatim: host).font(.caption).foregroundColor(.secondary)
                                    }
                                    if record.known == false { AppBadge(text: "Unrecognized", color: AppColors.critical) }
                                    Text(lanInventory.possiblyLiveRecordIDs(liveRowIDs: scanVM.devices.map(\.id)).contains(record.id)
                                         ? LANSavedRowView.maybeLiveText : BLESavedDeviceRowView.notSeenText).foregroundColor(.secondary)
                                }
                                Spacer()
                            }
                            if !editing {
                                HStack(spacing: 16) {
                                    AppBadge(text: "Saved", color: AppColors.info)
                                    Spacer()
                                    Button("Edit") { beginEditing(record) }.disabled(savedOnlyAvailability != .available)
                                    Button("Reset", role: .destructive) { confirmingForget = true }.disabled(!lanInventory.isWritable)
                                }
                                .font(.subheadline)
                                if case .disabled(let reason) = savedOnlyAvailability {
                                    Text(reason).font(.caption).foregroundColor(.secondary)
                                }
                            }
                        }
                    }
                    CardView {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Saved").font(.headline)
                            Divider()
                            if editing {
                                LANRecordEditor(draft: $draft, rawName: record.lastObserved.name ?? record.lastObserved.ip ?? "",
                                                isOwnPhone: false,
                                                detectedType: record.lastObserved.type.flatMap(DeviceType.init(rawValue:)) ?? .unknown)
                                if let editError { Text(editError).font(.caption).foregroundColor(AppColors.critical) }
                                HStack {
                                    Button("Cancel") { editing = false }
                                    Spacer()
                                    Button("Save") { saveEdit(record) }.bold()
                                }
                            } else {
                                let name = record.userName?.trimmingCharacters(in: .whitespacesAndNewlines)
                                DetailRow(label: "Name", value: (name?.isEmpty ?? true) ? "Not set" : (name ?? ""))
                                if let known = record.known { DetailRow(label: "Status", value: known ? "Known" : "Unrecognized") }
                                if record.typeOverride != nil { DetailRow(label: "Type", value: record.offlineType.label) }
                                if !record.notes.isEmpty {
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("Notes").foregroundColor(.secondary).font(.subheadline)
                                        Text(record.notes).font(.subheadline).textSelection(.enabled)
                                            .frame(maxWidth: .infinity, alignment: .leading)
                                    }
                                }
                                DetailRow(label: "First seen", value: when(record.firstSeen))
                                DetailRow(label: "Last seen", value: when(record.lastSeen))
                                ForEach(Array(record.identifiers.enumerated()), id: \.offset) { _, id in
                                    DetailRow(label: titles[id.kind] ?? "", value: id.raw ?? id.value, selectable: true)
                                }
                            }
                        }
                    }
                    CardView {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Last seen values").font(.headline)
                            Divider()
                            if let name = record.lastObserved.name { DetailRow(label: "Name", value: name, selectable: true) }
                            if let ip = record.lastObserved.ip { DetailRow(label: "Address", value: ip, selectable: true) }
                            DetailRow(label: "Manufacturer", value: record.lastObserved.manufacturer ?? "Unknown")
                            DetailRow(label: "Type", value: record.lastObserved.type.flatMap(DeviceType.init(rawValue:))?.label ?? "Unknown")
                            Text("These are the values from the last scan that heard this device.").font(.caption).foregroundColor(.secondary)
                        }
                    }
                }
            }
            .padding(.horizontal).padding(.vertical, 8)
        }
        .toolbar(.hidden, for: .navigationBar)
        .confirmationDialog("Reset \(record?.offlineTitle ?? "this device")? It is removed from your saved devices, with its name, notes and type.",
                            isPresented: $confirmingForget, titleVisibility: .visible) {
            Button("Reset", role: .destructive) { if let record { lanInventory.forget(recordID: record.id) } }
            Button("Cancel", role: .cancel) {}
        }
        // Reset removes the record, so there is nothing left to show.
        .onChange(of: record == nil) { _, gone in if gone { dismiss() } }
    }

    private var savedOnlyAvailability: LANEditAvailability { lanInventory.editAvailability(forRow: UUID()) }

    private func beginEditing(_ record: LANRecord) {
        draft = LANEdit(name: record.userName ?? "", icon: record.icon, notes: record.notes, enteredMAC: record.enteredMAC ?? "",
                        typeOverride: record.typeOverride.flatMap { $0 == record.lastObserved.type ? nil : $0 }, known: record.known)
        editError = nil
        editing = true
    }

    private func saveEdit(_ record: LANRecord) {
        switch lanInventory.save(draft, forRecord: record.id) {
        case .success: editing = false
        case .failure(let error): editError = error.message
        }
    }

    @ViewBuilder private var liveBody: some View {
        let device = self.device
        ScrollView {
            VStack(spacing: 16) {
                // Drawn in content, not as a system bar: the roots hide the bar, and a bar appearing on push shifts the layout.
                HStack {
                    Button { dismiss() } label: { Label("Back", systemImage: "chevron.left") }
                    Spacer()
                }
                CardView {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(spacing: 16) {
                            Image(systemName: device.shownIcon).font(.system(size: 40))
                                .foregroundColor(SecurityStatus.of(findings: device.securityFindings, settled: device.probesSettled).color)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(device.shownName).font(.title2.bold())
                                if device.saved?.name != nil, device.hostname != device.ipAddress {
                                    Text(verbatim: device.hostname).font(.caption).foregroundColor(.secondary)
                                }
                                Text(device.ipAddress).foregroundColor(.secondary)
                                if device.isMarkedUnrecognized { AppBadge(text: "Unrecognized", color: AppColors.critical) }
                                if device.isOnLocalSubnet == false {
                                    AppBadge(text: "Other network", color: AppColors.pending)
                                    Text("Not on the network you are connected to, so it may not be reachable directly.")
                                        .font(.caption).foregroundColor(.secondary)
                                }
                                if let skip = device.paymentVendorSkip {
                                    AppBadge(text: skip.badgeText, color: AppColors.pending)
                                    Text(PaymentVendorSkip.detail).font(.caption).foregroundColor(.secondary)
                                }
                                if let os = device.displayInferredOS { Text(os).font(.caption).foregroundColor(.secondary) }
                            }
                            Spacer()
                        }
                        savedControls(device)
                    }
                }

                CardView {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Device Info").font(.headline)
                        Divider()
                        let isOwnPhone = device.isOwnPhone(ownKeys: scanVM.ownAddressMatchKeys)
                        DetailRow(label: "MAC Address", value: device.macDisplay(isOwnPhone: isOwnPhone))
                        if let note = device.macNote(vendorLookup: { OUIDatabase.shared.manufacturer(for: $0) }) {
                            Text(note).font(.caption).foregroundColor(.secondary)
                        }
                        DetailRow(label: "Manufacturer", value: device.manufacturer ?? "Unknown")
                        if device.isApplianceMaker { AppBadge(text: "Appliance maker (vendor name is on the appliance list)", color: AppColors.pending) }
                        DetailRow(label: "Inferred OS", value: device.displayInferredOS ?? "Unknown")
                        if let server = device.ssdpServer { DetailRow(label: "Server header", value: server, selectable: true) }
                        if let skip = device.paymentVendorSkip {
                            Text(skip.note(offNetwork: device.isOnLocalSubnet == false)).font(.caption).foregroundColor(.secondary)
                        }
                    }
                }

                savedCard(device, record: lanInventory.record(forRow: device.id), isOwnPhone: device.isOwnPhone(ownKeys: scanVM.ownAddressMatchKeys))

                portsCard(device)

                CardView {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Network").font(.headline)
                        Divider()
                        ForEach(device.networkNote(ownCIDRs: scanVM.ownSubnetCIDRs), id: \.self) { line in
                            Text(verbatim: line).font(.subheadline).textSelection(.enabled)
                        }
                        if device.isOnLocalSubnet == false, !device.probeRequested, device.paymentVendorSkip == nil {
                            if let skip = txtMACSkip {
                                Text("Probe request not available: \(skip.vendor) makes payment or roadside equipment (from the MAC in its TXT record)")
                                    .font(.caption).foregroundColor(.secondary)
                            } else {
                                Button("Probe this device") { confirmingProbe = true }
                                    .buttonStyle(.bordered)
                            }
                        }
                    }
                }
                .confirmationDialog(Self.probeConfirmation(ip: device.ipAddress, phoneCIDRs: scanVM.ownSubnetCIDRs),
                                    isPresented: $confirmingProbe, titleVisibility: .visible) {
                    Button("Probe") { scanVM.probeAnyway(ip: device.ipAddress) }
                    Button("Cancel", role: .cancel) {}
                }

                // Never empty: a device with no resolved list still lists the address shown in its header.
                let addresses = device.addresses.isEmpty ? [device.ipAddress] : device.addresses
                if !addresses.isEmpty {
                    CardView {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Addresses").font(.headline)
                            Divider()
                            ForEach(addresses, id: \.self) { address in
                                DetailRow(label: address.contains(":") ? "IPv6" : "IPv4", value: address, selectable: true)
                            }
                        }
                    }
                }

                if !device.securityFindings.isEmpty {
                    CardView {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Security Findings").font(.headline)
                            Divider()
                            ForEach(device.securityFindings) { finding in
                                FindingRowView(finding: finding)
                                if finding.id != device.securityFindings.last?.id { Divider() }
                            }
                        }
                    }
                }
            }
            .padding(.horizontal).padding(.vertical, 8)
        }
        .toolbar(.hidden, for: .navigationBar)
    }

    /// The Saved badge with Edit and Reset, laid out like the Bluetooth saved controls. Edit says why when it is off.
    @ViewBuilder private func savedControls(_ device: DiscoveredDevice) -> some View {
        if !editing {
            let availability = lanInventory.editAvailability(forRow: device.id)
            HStack(spacing: 16) {
                if device.saved?.isEdited == true { AppBadge(text: "Saved", color: AppColors.info) }
                Spacer()
                Button("Edit") { beginEditing(device) }.disabled(availability != .available)
                if device.saved != nil {
                    Button("Reset", role: .destructive) { confirmingForget = true }
                        .disabled(!lanInventory.isWritable)
                }
            }
            .font(.subheadline)
            if case .disabled(let reason) = availability {
                Text(reason).font(.caption).foregroundColor(.secondary)
            }
        }
    }

    private func beginEditing(_ device: DiscoveredDevice) {
        draft = LANRecordEditor.draft(for: device)
        editError = nil
        editing = true
    }

    /// What the saved inventory holds for this device, or the form to name it.
    private func savedCard(_ device: DiscoveredDevice, record: LANRecord?, isOwnPhone: Bool) -> some View {
        let matched: String
        switch lanInventory.matchedBy[device.id] {
        case .mac: matched = "MAC address"
        case .host: matched = "Host name"
        default: matched = "IP address only"
        }
        let when: (Date) -> String = { $0.formatted(date: .abbreviated, time: .shortened) }
        let titles: [LANIdentifierKind: String] = [.mac: "MAC address", .host: "Host name", .ip: "IP address"]
        return CardView {
            VStack(alignment: .leading, spacing: 10) {
                Text("Saved").font(.headline)
                Divider()
                if editing {
                    LANRecordEditor(draft: $draft, rawName: device.hostname, isOwnPhone: isOwnPhone, detectedType: device.deviceType)
                    if let editError { Text(editError).font(.caption).foregroundColor(AppColors.critical) }
                    HStack {
                        Button("Cancel") { editing = false }
                        Spacer()
                        Button("Save") { saveEdit(device) }.bold()
                    }
                } else {
                    DetailRow(label: "Name", value: device.saved?.displayName ?? "Not set")
                    if let known = device.saved?.known { DetailRow(label: "Status", value: known ? "Known" : "Unrecognized") }
                    if device.shownType != device.deviceType { DetailRow(label: "Type", value: device.shownType.label) }
                    if let notes = device.saved?.notes, !notes.isEmpty {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Notes").foregroundColor(.secondary).font(.subheadline)
                            Text(notes).font(.subheadline).textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    if let record {
                        DetailRow(label: "First seen", value: when(record.firstSeen))
                        DetailRow(label: "Last seen", value: when(record.lastSeen))
                        Text("Last seen is the last scan that heard this device.").font(.caption).foregroundColor(.secondary)
                        DetailRow(label: "Matched by", value: matched)
                        ForEach(Array(record.identifiers.enumerated()), id: \.offset) { _, id in
                            DetailRow(label: titles[id.kind] ?? "", value: id.raw ?? id.value, selectable: true)
                        }
                        if device.saved?.byAddress == true {
                            Text("This device reported no MAC address or host name. If your router gives \(device.ipAddress) to another device, this name follows the address.")
                                .font(.caption).foregroundColor(.secondary)
                        }
                    } else {
                        Text("Not saved yet. Naming this device saves it.").font(.caption).foregroundColor(.secondary)
                    }
                    if isOwnPhone, device.macAddress == nil {
                        if let entered = device.saved?.enteredMAC {
                            DetailRow(label: "Wi-Fi address", value: "\(entered) (entered by you)", selectable: true)
                        } else {
                            Text(DiscoveredDevice.ownMACPointer).font(.caption).foregroundColor(.secondary)
                        }
                    } else if lanInventory.macsHidden, let record, !record.identifiers.contains(where: { $0.kind == .mac }) {
                        Text("MAC addresses are not available on this network or iOS version.")
                            .font(.caption).foregroundColor(.secondary)
                    }
                }
            }
        }
        .confirmationDialog("Reset \(device.shownName)? Its name, icon, notes, type and status are cleared. The device stays on your network list.", isPresented: $confirmingForget, titleVisibility: .visible) {
            Button("Reset", role: .destructive) {
                if let id = device.saved?.recordID { lanInventory.forget(recordID: id) }
            }
            Button("Cancel", role: .cancel) {}
        }
    }

    private func saveEdit(_ device: DiscoveredDevice) {
        switch lanInventory.save(draft, forRow: device.id) {
        case .success: editing = false
        case .failure(let error): editError = error.message
        }
    }

    /// What is open, advertised or refused on this device, with the advertisement names and TXT records behind a disclosure.
    private func portsCard(_ device: DiscoveredDevice) -> some View {
        let summary = PortsAndServices(device: device)
        return CardView {
            VStack(alignment: .leading, spacing: 10) {
                Text("Ports and Services").font(.headline)
                Divider()
                if summary.isEmpty {
                    Text("No open or advertised ports.").font(.caption).foregroundColor(.secondary)
                }
                ForEach(summary.rows) { portLine($0) }
                ForEach(summary.notes, id: \.self) { Text($0).font(.subheadline) }
                if !device.bonjourServices.isEmpty {
                    DisclosureGroup {
                        bonjourDetails(device.bonjourServices)
                    } label: {
                        Text("Bonjour details").font(.subheadline)
                    }
                }
            }
        }
    }

    /// One port line: three columns, stacked at accessibility text sizes where columns would break words apart.
    private func portLine(_ row: PortsAndServices.Row) -> some View {
        let stacked = dynamicTypeSize.isAccessibilitySize
        let layout = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
                             : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 8))
        return layout {
            // Side by side an empty column keeps the others aligned; stacked it would only be a blank line.
            if !stacked || row.portText != nil {
                Text(verbatim: row.portText ?? "").font(.subheadline.weight(.semibold))
                    .frame(minWidth: 76, alignment: .leading)
            }
            if !stacked || !row.serviceTypes.isEmpty {
                Text(verbatim: row.serviceTypes.joined(separator: ", ")).font(.subheadline)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            if !stacked || !row.stateText.isEmpty {
                Text(row.stateText).font(.caption).foregroundColor(.secondary)
                    .multilineTextAlignment(stacked ? .leading : .trailing)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .textSelection(.enabled)
        .accessibilityElement(children: .combine)
    }

    private func bonjourDetails(_ services: [BonjourService]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(services) { svc in
                VStack(alignment: .leading, spacing: 2) {
                    Text(svc.serviceType).font(.subheadline.weight(.semibold))
                    Text(svc.serviceName).font(.caption).foregroundColor(.secondary)
                    if svc.port > 0 { Text("Advertised port \(String(svc.port))").font(.caption2).foregroundColor(.secondary) }
                    if svc.serviceType == "_matterc._udp", let dt = svc.txtRecords["DT"], let name = BonjourTypeCatalog.matterDeviceTypeName(dt) {
                        Text(verbatim: "Matter device type: \(name) (DT \(dt))").font(.caption2).foregroundColor(.secondary)
                    }
                    ForEach(svc.txtRecords.sorted(by: { $0.key < $1.key }), id: \.key) { key, value in
                        Text(verbatim: "\(key): \(value)").font(.caption2).foregroundColor(.secondary)
                    }
                }
                if svc.id != services.last?.id { Divider() }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.top, 8)
    }

    /// The payment or roadside skip implied by the MAC in the device's TXT record, if any.
    private var txtMACSkip: PaymentVendorSkip? {
        device.macAddress.flatMap { PaymentVendorGate.vendorSkip(forMAC: $0, sentTrigger: false, vendorLookup: OUIDatabase.shared.manufacturer(for:)) }
    }

    /// The confirmation text, with the literal address and this phone's CIDRs.
    static func probeConfirmation(ip: String, phoneCIDRs: [String]) -> String {
        "\(ip) is outside \(phoneCIDRs.joined(separator: ", ")). mDNSShark will send its standard probes (about 50 packets) to this one address through your router. The payment-terminal check cannot run across a router. Only probe networks you are allowed to test."
    }
}
