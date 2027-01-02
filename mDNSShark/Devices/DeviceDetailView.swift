// mDNSShark/Devices/DeviceDetailView.swift
import SwiftUI
import DeviceFingerprint
import WidgetSnapshot

struct DeviceDetailView: View {
    @EnvironmentObject var scanVM: NetworkScanViewModel
    @EnvironmentObject var securityVM: SecurityViewModel
    @EnvironmentObject var lanInventory: LANInventory
    @Environment(\.dismiss) private var dismiss
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    // Navigation-time snapshot. Only a fallback; see `device` below.
    private let snapshot: DiscoveredDevice
    @State private var editing = false
    @State private var confirmingForget = false
    @State private var openRequest: RequestOpening?
    @State private var openFinding: OpenFindings?
    @State private var showsAdvisories = false
    @State private var neighbours = NeighbourTable()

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
                if let record {
                    CardView {
                        VStack(alignment: .leading, spacing: 12) {
                            AdaptiveRow {
                                Image(systemName: record.offlineIcon).font(.largeTitle).foregroundColor(AppColors.info)
                                    .opacity(LANSavedRowView.dimmedIconOpacity)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(verbatim: record.offlineTitle).font(.title2.bold())
                                    if let host = record.offlineRawHost {
                                        Text(verbatim: host).font(.body).foregroundColor(.secondary)
                                    }
                                    if record.known == false { AppBadge(text: "Unrecognized", color: AppColors.Badge.critical, sizedFor: AppBadge.deviceTexts) }
                                    if !lanInventory.otherNetworkIDs(among: [record], cidr: scanVM.networkCIDR).isEmpty {
                                        Text(verbatim: record.subnetsText).font(.body.monospaced()).foregroundColor(.secondary)
                                        AppBadge(text: "Other network", color: AppColors.Badge.neutral, sizedFor: AppBadge.deviceTexts)
                                    }
                                    Text(lanInventory.possiblyLiveRecordIDs(liveRowIDs: scanVM.devices.map(\.id)).contains(record.id)
                                         ? LANSavedRowView.maybeLiveText : BLESavedDeviceRowView.notSeenText).foregroundColor(.secondary)
                                }
                                Spacer()
                            }
                            AdaptiveRow {
                                AppBadge(text: "Saved", color: AppColors.Badge.info)
                                Spacer()
                                Button { editing = true } label: { Text("Edit").tapTarget() }.disabled(savedOnlyAvailability != .available)
                                Button(role: .destructive) { confirmingForget = true } label: { Text("Reset").tapTarget() }.disabled(!lanInventory.isWritable)
                            }
                            .font(.body)
                            if case .disabled(let reason) = savedOnlyAvailability {
                                Text(reason).font(.body).foregroundColor(.secondary)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    FCCCardView(fccID: record.fccID, isModule: record.fccIsModule ?? false,
                                disabledReason: savedOnlyDisabledReason) { id, isModule in
                        lanInventory.setFCCID(id, isModule: isModule, forRecord: record.id)
                    }
                    TitledCard(title: "Saved") {
                        VStack(alignment: .leading, spacing: 10) {
                            let name = record.userName?.trimmingCharacters(in: .whitespacesAndNewlines)
                            DetailRow(label: "Name", value: (name?.isEmpty ?? true) ? "Not set" : (name ?? ""))
                            if let known = record.known { DetailRow(label: "Status", value: known ? "Known" : "Unrecognized") }
                            if record.typeOverride != nil { DetailRow(label: "Type", value: record.offlineType.label) }
                            if !record.notes.isEmpty {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Notes").foregroundColor(.secondary).font(.body)
                                    Text(record.notes).font(.body).textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                            }
                            DetailRow(label: "First seen", value: when(record.firstSeen))
                            DetailRow(label: "Last seen", value: when(record.lastSeen))
                            lastChange(record)
                            ForEach(Array(record.identifiers.enumerated()), id: \.offset) { _, id in
                                DetailRow(label: titles[id.kind] ?? "", value: id.raw ?? id.value, selectable: true, whole: id.kind == .mac)
                            }
                        }
                    }
                    TitledCard(title: "Last seen values") {
                        VStack(alignment: .leading, spacing: 10) {
                            if let name = record.lastObserved.name { DetailRow(label: "Name", value: name, selectable: true) }
                            if let ip = record.lastObserved.ip { DetailRow(label: "Address", value: ip, selectable: true) }
                            DetailRow(label: "Manufacturer", value: record.lastObserved.manufacturer ?? "Unknown")
                            if let type = record.lastObserved.type.flatMap(DeviceType.init(rawValue:)), type != .unknown { DetailRow(label: "Type", value: type.label) }
                            SavedValues(values: record.lastObserved)
                            Text(SavedValues.origin(record.lastObserved)).font(.body).foregroundColor(.secondary)
                        }
                    }
                }
            }
            .padding(.horizontal).padding(.vertical, 8)
        }
        .detailScreen("Device details")
        .onLinkArrival { editing = false }
        .sheet(isPresented: $editing) { if let record { LANRecordEditSheet(record: record) } }
        .confirmationDialog("Reset \(record?.offlineTitle ?? "this device")? It is removed from your saved devices, with its name, notes, type and FCC ID.",
                            isPresented: $confirmingForget, titleVisibility: .visible) {
            Button("Reset", role: .destructive) { if let record { lanInventory.forget(recordID: record.id) } }
            Button("Cancel", role: .cancel) {}
        }
        // Reset removes the record, so there is nothing left to show.
        .onChange(of: record == nil) { _, gone in if gone { dismiss() } }
    }

    private var savedOnlyAvailability: LANEditAvailability { lanInventory.editAvailability(forRow: UUID()) }

    private var savedOnlyDisabledReason: String? {
        if case .disabled(let reason) = savedOnlyAvailability { return reason }
        return nil
    }

    private func fccCard(_ device: DiscoveredDevice) -> some View {
        var reason: String?
        if case .disabled(let why) = lanInventory.editAvailability(forRow: device.id) { reason = why }
        return FCCCardView(fccID: device.saved?.fccID, isModule: device.saved?.fccIsModule ?? false,
                           disabledReason: reason) { id, isModule in
            lanInventory.setFCCID(id, isModule: isModule, forRow: device.id)
        }
    }

    @ViewBuilder private var liveBody: some View {
        let device = self.device
        let system = device.shownSystem
        ScrollView {
            VStack(spacing: 16) {
                CardView {
                    VStack(alignment: .leading, spacing: 12) {
                        AdaptiveRow {
                            Image(systemName: device.shownIcon).font(.largeTitle)
                                .foregroundColor(SecurityStatus.of(findings: device.securityFindings, coverage: device.probeCoverage).color)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(device.shownName).font(.title2.bold())
                                if device.saved?.name != nil, device.hostname != device.ipAddress {
                                    Text(verbatim: device.hostname).font(.body).foregroundColor(.secondary)
                                }
                                Text(device.ipAddress).foregroundColor(.secondary)
                                ForEach(device.addressNotes(isOwnPhone: device.isOwnPhone(ownKeys: scanVM.ownAddressMatchKeys), ownCIDRs: scanVM.ownSubnetCIDRs), id: \.self) {
                                    Text($0).font(.body).foregroundColor(.secondary)
                                }
                                if device.isMarkedUnrecognized { AppBadge(text: "Unrecognized", color: AppColors.Badge.critical, sizedFor: AppBadge.deviceTexts) }
                                if device.isOnLocalSubnet == false {
                                    AppBadge(text: "Other network", color: AppColors.Badge.neutral, sizedFor: AppBadge.deviceTexts)
                                    Text("Not on the network you are connected to, so it may not be reachable directly.")
                                        .font(.body).foregroundColor(.secondary)
                                }
                                if let os = system.name { Text(os).font(.body).foregroundColor(.secondary) }
                            }
                            Spacer()
                        }
                        savedControls(device)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                let own = device.securityFindings.filter { $0.source != .vendorAdvisory }
                let advisories = device.securityFindings.filter { $0.source == .vendorAdvisory }
                if !own.isEmpty { TitledCard(title: "Findings") { findingRows(own) } }
                if !advisories.isEmpty { advisoriesCard(advisories) }

                TitledCard(title: "Device Info") {
                    VStack(alignment: .leading, spacing: 10) {
                        let isOwnPhone = device.isOwnPhone(ownKeys: scanVM.ownAddressMatchKeys)
                        DetailRow(label: "MAC Address", value: device.macDisplay(isOwnPhone: isOwnPhone),
                                  whole: device.macAddress != nil || (isOwnPhone && device.saved?.enteredMAC != nil))
                        if isOwnPhone, device.macAddress == nil, device.saved?.enteredMAC == nil {
                            Text(DiscoveredDevice.ownMACPointer).font(.body).foregroundColor(.secondary)
                        }
                        if let note = device.missingMACNote(isOwnPhone: isOwnPhone, macsListed: scanVM.arpListedMACs) {
                            Text(note).font(.body).foregroundColor(.secondary)
                        }
                        if let note = device.macNote(vendorLookup: { OUIDatabase.shared.manufacturer(for: $0) }) {
                            Text(note).font(.body).foregroundColor(.secondary)
                        }
                        otherValues("MAC Address", device.otherMACs, whole: true)
                        DetailRow(label: "Manufacturer", value: device.manufacturer ?? (device.hasLocallyAdministeredMAC ? "Unknown (private MAC)" : "Unknown"))
                        if let model = device.model { DetailRow(label: "Model", value: model, literal: true) }
                        if !device.otherNames.isEmpty { DetailRow(label: "Also named", value: device.otherNames.joined(separator: ", "), selectable: true) }
                        if let chip = device.chipMaker { DetailRow(label: "Network chip", value: chip) }
                        otherValues("Manufacturer", device.otherManufacturers)
                        if let type = device.typeText { DetailRow(label: "Type", value: type) }
                        if device.isApplianceMaker { Text("Appliance maker (vendor name is on the appliance list)").font(.body).foregroundColor(.secondary) }
                        DetailRow(label: "Inferred OS", value: system.name ?? "Unknown")
                        if let reason = system.reason { Text(reason).font(.body).foregroundColor(.secondary) }
                        otherValues("System", device.otherSystems)
                        if let time = device.replyTimeText, !isOwnPhone { DetailRow(label: "Reply time", value: time) }
                        ForEach(device.routerNames, id: \.self) { DetailRow(label: "Router DNS name", value: $0, selectable: true) }
                        ForEach(device.ssdpServers, id: \.self) { DetailRow(label: "Server header", value: $0, selectable: true) }
                    }
                }

                fccCard(device)

                savedCard(device, record: lanInventory.record(forRow: device.id), isOwnPhone: device.isOwnPhone(ownKeys: scanVM.ownAddressMatchKeys))

                portsCard(device)

                ShowPacketsCard(ip: device.ipAddress)

                ReceivedDetailsCard(device: device)
                CertificateCards(certificates: device.certificatesByPort)

                TitledCard(title: "Network") {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(device.networkNote(ownCIDRs: scanVM.ownSubnetCIDRs), id: \.self) { line in
                            Text(verbatim: line).font(.body).textSelection(.enabled)
                        }
                        if device.isDefaultGateway == true, scanVM.arpAnswersForAll {
                            Text("Every address on this network answers ARP, so silent devices cannot be told apart.").font(.body)
                        }
                    }
                }

                // Never empty: a device with no resolved list still lists the address shown in its header.
                let addresses = device.addresses.isEmpty ? [device.ipAddress] : device.addresses
                if !addresses.isEmpty {
                    TitledCard(title: "Addresses") {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(addresses, id: \.self) { address in
                                DetailRow(label: address.contains(":") ? "IPv6" : "IPv4", value: address, selectable: true)
                            }
                            ForEach(neighbours.ipv6Addresses(mac: device.macAddress, known: addresses), id: \.self) { DetailRow(label: "IPv6", value: $0, selectable: true) }
                            ForEach(neighbours.arpLines(for: addresses), id: \.self) { DetailRow(label: "ARP", value: $0) }
                            ForEach(device.ssdpLocations, id: \.self) { DetailRow(label: "SSDP location", value: $0, literal: true) }
                        }
                    }
                }
            }
            .padding(.horizontal).padding(.vertical, 8)
        }
        .detailScreen("Device details")
        .opensFindings($openFinding, linksToDevice: false)
        // Read again when a scan starts or ends, because a scan is what makes the system ask.
        .task(id: scanVM.isScanning) { neighbours = await scanVM.neighbourTable() }
    }

    /// The values other sources gave, each named after its source.
    private func otherValues(_ field: String, _ values: [SourcedValue], whole: Bool = false) -> some View {
        ForEach(values, id: \.self) { DetailRow(label: ReceivedDetails.label(field, $0), value: $0.value, whole: whole, literal: !whole) }
    }

    private func findingRows(_ findings: [SecurityFinding]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(findings) { finding in
                Button { openFinding = OpenFindings(findings: [finding]) } label: {
                    FindingRowView(finding: finding, showDeviceName: false).padding(.vertical, 4).tapTarget()
                }
                .buttonStyle(.plain)
                if finding.id != findings.last?.id { Divider() }
            }
        }
    }

    /// About the maker, not this device, so it is apart from the findings and starts folded.
    private func advisoriesCard(_ advisories: [SecurityFinding]) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            FoldHeader(title: FindingTerm.advisory.plural, count: advisories.count, isFolded: !showsAdvisories) { showsAdvisories.toggle() }
                .padding(.horizontal, 16)
            if showsAdvisories {
                CardView { findingRows(advisories).frame(maxWidth: .infinity, alignment: .leading) }
                Text(SecurityFinding.advisoryNote).font(.body).foregroundStyle(.secondary).padding(.horizontal, 16).padding(.top, 8)
            }
        }
    }

    /// The Saved badge with Edit and Reset, laid out like the Bluetooth saved controls. Edit opens the sheet,
    /// and says why when it is off.
    @ViewBuilder private func savedControls(_ device: DiscoveredDevice) -> some View {
        let availability = lanInventory.editAvailability(forRow: device.id)
        AdaptiveRow {
            if device.saved?.isEdited == true { AppBadge(text: "Saved", color: AppColors.Badge.info) }
            Spacer()
            Button { editing = true } label: { Text("Edit").tapTarget() }.disabled(availability != .available)
            if device.saved != nil {
                Button(role: .destructive) { confirmingForget = true } label: { Text("Reset").tapTarget() }
                    .disabled(!lanInventory.isWritable)
            }
        }
        .font(.body)
        if case .disabled(let reason) = availability {
            Text(reason).font(.body).foregroundColor(.secondary)
        }
    }

    @ViewBuilder private func lastChange(_ record: LANRecord) -> some View {
        if let change = lanInventory.lastChange(forRecord: record.id) {
            DetailRow(label: "Last change", value: "\(change.event.kind == .notSeen ? "Not seen" : LANChangeRowModel.title(change.event.kind)), "
                      + change.scannedAt.formatted(date: .abbreviated, time: .omitted))
        }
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
        return TitledCard(title: "Saved") {
            VStack(alignment: .leading, spacing: 10) {
                DetailRow(label: "Name", value: device.saved?.displayName ?? "Not set")
                if let known = device.saved?.known { DetailRow(label: "Status", value: known ? "Known" : "Unrecognized") }
                if device.shownType != device.deviceType, let type = device.typeText { DetailRow(label: "Type", value: type) }
                if let notes = device.saved?.notes, !notes.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Notes").foregroundColor(.secondary).font(.body)
                        Text(notes).font(.body).textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                if let record {
                    DetailRow(label: "First seen", value: when(record.firstSeen))
                    DetailRow(label: "Last seen", value: when(record.lastSeen))
                    Text("Last seen is the last scan that heard this device.").font(.body).foregroundColor(.secondary)
                    lastChange(record)
                    DetailRow(label: "Matched by", value: matched)
                    ForEach(Array(record.identifiers.enumerated()), id: \.offset) { _, id in
                        DetailRow(label: titles[id.kind] ?? "", value: id.raw ?? id.value, selectable: true, whole: id.kind == .mac)
                    }
                    if device.saved?.byAddress == true {
                        Text("This device reported no MAC address or host name. If your router gives \(device.ipAddress) to another device, this name follows the address.")
                            .font(.body).foregroundColor(.secondary)
                    }
                } else {
                    Text("Not saved yet. Naming this device saves it.").font(.body).foregroundColor(.secondary)
                }
                if isOwnPhone, device.macAddress == nil {
                    if let entered = device.saved?.enteredMAC {
                        DetailRow(label: "Wi-Fi address", value: "\(entered) (entered by you)", selectable: true, whole: true)
                    }
                } else if lanInventory.macsHidden, let record, !record.identifiers.contains(where: { $0.kind == .mac && LANMatcher.normalizeMAC($0.value) != nil }) {
                    Text("MAC addresses are not available on this network or iOS version.")
                        .font(.body).foregroundColor(.secondary)
                }
            }
        }
        .onLinkArrival { editing = false }
        .sheet(isPresented: $editing) { LANRecordEditSheet(device: device, isOwnPhone: isOwnPhone) }
        .confirmationDialog("Reset \(device.shownName)? Its name, icon, notes, type, status and FCC ID are cleared. The device stays on your network list.", isPresented: $confirmingForget, titleVisibility: .visible) {
            Button("Reset", role: .destructive) {
                if let id = device.saved?.recordID { lanInventory.forget(recordID: id) }
            }
            Button("Cancel", role: .cancel) {}
        }
    }

    /// What is open, advertised or refused on this device, with the advertisement names and TXT records behind a disclosure.
    private func portsCard(_ device: DiscoveredDevice) -> some View {
        let summary = PortsAndServices(device: device)
        return TitledCard(title: "Ports and Services") {
            VStack(alignment: .leading, spacing: 10) {
                if device.probeCoverage == .probed { RecheckButton(device: device).font(.body).buttonStyle(.borderless).frame(minHeight: 44) }
                if summary.isEmpty {
                    Text("No open or advertised ports.").font(.body).foregroundColor(.secondary)
                }
                ForEach(summary.rows) { row in
                    if let draft = DevicePortRequest.draft(for: row, device: device) {
                        AdaptiveRow(spacing: 8) {
                            // The button takes the place of "Open Port", which it implies; stacked there is room for both.
                            portLine(row, state: dynamicTypeSize.isAccessibilitySize ? row.stateText : row.detail ?? "")
                            Button("New request") { openRequest = .prepared(draft, note: nil) }
                                .font(.body.weight(.semibold)).buttonStyle(.borderless).fixedSize(horizontal: false, vertical: true)
                                .frame(minHeight: 44)
                                .accessibilityLabel("New request to open port \(String(row.port ?? 0))")
                        }
                    } else {
                        portLine(row, state: row.stateText)
                    }
                }
                ForEach(summary.notes, id: \.self) { Text($0).font(.body) }
                if !device.bonjourServices.isEmpty {
                    DisclosureGroup {
                        bonjourDetails(device.bonjourServices)
                    } label: {
                        Text("Bonjour details").font(.body)
                    }
                }
            }
        }
        .requestEditor($openRequest)
    }

    /// One port line: three columns, stacked at accessibility text sizes where columns would break words apart.
    private func portLine(_ row: PortsAndServices.Row, state: String) -> some View {
        let stacked = dynamicTypeSize.isAccessibilitySize
        let layout = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
                             : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 8))
        return layout {
            // Side by side an empty column keeps the others aligned; stacked it would only be a blank line.
            if !stacked || row.portText != nil {
                Text(verbatim: row.portText ?? "").font(.body.weight(.semibold))
                    .frame(minWidth: 76, alignment: .leading)
            }
            if !stacked || !row.serviceTypes.isEmpty {
                Text(verbatim: row.serviceTypes.joined(separator: ", ")).font(.body)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            if !state.isEmpty {
                Text(verbatim: state).font(.body).foregroundColor(.secondary)
                    .multilineTextAlignment(stacked ? .leading : .trailing)
                    // An empty column in the middle gives its room to the state.
                    .layoutPriority(row.serviceTypes.isEmpty ? 1 : 0)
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
                    Text(svc.serviceType).font(.body.weight(.semibold))
                    Text(svc.serviceName).font(.body).foregroundColor(.secondary)
                    if svc.port > 0 { Text("Advertised port \(String(svc.port))").font(.body).foregroundColor(.secondary) }
                    if svc.serviceType == "_matterc._udp", let dt = svc.txtRecords["DT"], let name = BonjourTypeCatalog.matterDeviceTypeName(dt) {
                        Text(verbatim: "Matter device type: \(name) (DT \(dt))").font(.body).foregroundColor(.secondary)
                    }
                    ForEach(svc.notes + svc.txtLines, id: \.self) { Text(verbatim: $0).font(.body).foregroundColor(.secondary) }
                }
                if svc.id != services.last?.id { Divider() }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.top, 8)
    }
}
