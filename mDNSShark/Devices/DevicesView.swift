// mDNSShark/Devices/DevicesView.swift
import SwiftUI
import DeviceFingerprint

/// The value a Saved row pushes, so no other bare UUID destination can collide with it.
struct SavedRecordLink: Hashable { let id: UUID }

/// The device a deep link opens.
private struct LiveDeviceLink: Hashable { let id: UUID }

/// A delete that waits for the user's answer, because something they entered goes with the device.
private struct PendingDelete {
    let name: String
    let action: () -> Void
}

struct DevicesView: View {
    @EnvironmentObject var scanVM: NetworkScanViewModel
    @EnvironmentObject var securityVM: SecurityViewModel
    @EnvironmentObject var deepLinks: DeepLinkRouter
    @EnvironmentObject var bluetoothVM: BluetoothViewModel
    @EnvironmentObject var lanInventory: LANInventory
    @State private var filter: DevicesFilter = .lan
    @State private var path = NavigationPath()
    @State private var editingDevice: DiscoveredDevice?
    @State private var pendingDelete: PendingDelete?
    @State private var export = ExportState()
    @State private var openRequest: RequestOpening?
    /// Read here so changing the Settings choice re-sorts the list at once.
    @AppStorage(LANViewOrder.storageKey) private var lanOrderRaw = LANViewOrder.default.rawValue

    private var accessState: BluetoothAccessState {
        BluetoothAccessState.from(authorization: bluetoothVM.authorization, power: bluetoothVM.powerState)
    }

    var body: some View {
        NavigationStack(path: $path) {
            Group {
                switch filter {
                case .lan: lanList
                case .bluetooth: bluetoothList
                case .requests: requestsList
                }
            }
            .overlay(alignment: .bottomTrailing) {
                if filter == .bluetooth, accessState == .ready { scanButton }
            }
            // Value-based, so an open Saved detail stays when its row leaves the list at the next scan.
            .navigationDestination(for: SavedRecordLink.self) { DeviceDetailView(savedRecordID: $0.id).environment(\.closedByPath, true) }
            .navigationDestination(for: ChangesLink.self) { _ in ChangesView().environment(\.closedByPath, true) }
            .changedDeviceDestination(closedByPath: true)
            .navigationDestination(for: LiveDeviceLink.self) { link in
                if let device = scanVM.devices.first(where: { $0.id == link.id }) {
                    DeviceDetailView(device: device).environment(\.closedByPath, true)
                }
            }
            .titleRow(.devices)
        }
        .alert("Delete this device?", isPresented: Binding(get: { pendingDelete != nil }, set: { if !$0 { pendingDelete = nil } }),
               presenting: pendingDelete) { pending in
            Button("Delete", role: .destructive, action: pending.action)
            Button("Cancel", role: .cancel) {}
        } message: { pending in
            Text("What you saved for \(pending.name) is deleted too. A device that is still nearby or on the network comes back with the next scan.")
        }
        // On the stable stack, away from the list's own edit sheet, so each presentation has its own host.
        .exports(kind: DeviceListExport.fileKind, state: $export)
        .onLinkArrival {
            editingDevice = nil
            pendingDelete = nil
            // Two screens deep (history, then a device), the screens' own dismissals close only one.
            path = NavigationPath()
        }
        // Waits for the last sheet or screen to finish closing; a push during that animation is lost.
        .task(id: deepLinks.deviceLinkID) {
            guard let id = deepLinks.deviceLinkID else { return }
            try? await Task.sleep(for: .milliseconds(600))
            guard !Task.isCancelled else { return }
            path = NavigationPath([LiveDeviceLink(id: id)])
            deepLinks.deviceLinkID = nil
        }
    }

    // MARK: LAN list

    /// The LAN filter is a List so cards can swipe right to edit. No TimelineView: LAN rows do not age.
    @ViewBuilder private var lanList: some View {
        let offline = lanInventory.offlineRecords(liveRowIDs: scanVM.devices.map(\.id), isScanning: scanVM.isScanning)
        let latest = lanInventory.latestEntry
        let plan = DevicesListPlan.make(filter: .lan, devices: scanVM.devices, peripherals: bluetoothVM.peripherals,
                                        saved: bluetoothVM.saved, now: Date(),
                                        lanOrder: LANViewOrder(rawValue: lanOrderRaw) ?? .default, savedLAN: offline,
                                        maybeLive: lanInventory.possiblyLiveRecordIDs(liveRowIDs: scanVM.devices.map(\.id)),
                                        otherNetwork: lanInventory.otherNetworkIDs(among: offline, cidr: scanVM.networkCIDR), changes: latest?.events ?? [])
        List {
            Section {
                filterPicker
                NetworkLineView(line: NetworkLine(cidr: scanVM.networkCIDR, total: scanVM.devices.count,
                                                  counts: securityVM.statusCounts(among: scanVM.devices), isScanning: scanVM.isScanning))
                    .clearListRow()
                if scanVM.devices.count > 1 { orderMenu }
                if scanVM.showsFewDevicesHint { FewDevicesNote().clearListRow() }
            }
            TabBanners(tab: .devices)

            if plan.isEmpty {
                Section { emptyState.clearListRow() }
            } else {
                sections(of: plan) { lanRow($0) }
            }

            if !scanVM.unattachedServices.isEmpty {
                UnattachedServicesSection(services: scanVM.unattachedServices)
            }
        }
        .listStyle(.insetGrouped)
        .contentMargins(.top, 8, for: .scrollContent)
        .listSectionSpacing(.compact)
        .animation(.default, value: plan.sections.flatMap(\.rows).map(\.id))
        .sheet(item: $editingDevice) { device in
            LANRecordEditSheet(device: device, isOwnPhone: device.isOwnPhone(ownKeys: scanVM.ownAddressMatchKeys))
        }
    }

    /// Names the order in use; the same setting as in Settings.
    private var orderMenu: some View {
        Menu {
            Picker("Order", selection: $lanOrderRaw) {
                ForEach(LANViewOrder.allCases) { Text($0.label).tag($0.rawValue) }
            }
        } label: {
            Label((LANViewOrder(rawValue: lanOrderRaw) ?? .default).label, systemImage: "arrow.up.arrow.down").font(.body).tapTarget()
                // The whole line opens the menu, not only the words.
                .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
        }
        .accessibilityLabel("Order: \((LANViewOrder(rawValue: lanOrderRaw) ?? .default).label)")
        .padding(.horizontal, 12)
        .clearListRow()
    }

    private var filterPicker: some View {
        HStack(spacing: 8) {
            Picker("Show", selection: $filter) {
                ForEach(DevicesFilter.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .accessibilityLabel("Device filter")
            if filter == .lan {
                ExportButton(label: "Share device list", title: "Share device list as", formats: ExportFormat.devices, state: $export) { shareDevices(as: $0) }
                    .disabled(scanVM.devices.isEmpty)
                    .accessibilityHint(scanVM.devices.isEmpty ? "Scan first" : "")
            } else if filter == .requests {
                Button { openRequest = .new } label: { Image(systemName: "plus.circle.fill").font(.title3).tapTarget() }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("New request")
            }
        }
        .clearListRow()
    }

    private func shareDevices(as format: ExportFormat) {
        let list = scanVM.deviceListExport(inventory: lanInventory)
        switch format {
        case .csv: export.share(kind: DeviceListExport.fileKind, ext: "csv") { Data(list.csv().utf8) }
        case .json: export.share(kind: DeviceListExport.fileKind, ext: "json") { try list.json() }
        case .text, .pdf: export.share(text: list.text())
        }
    }

    /// The plan's sections as grouped list sections; an empty title draws no header.
    private func sections(of plan: DevicesListPlan, @ViewBuilder row: @escaping (DevicesListPlan.Row) -> some View) -> some View {
        ForEach(plan.sections) { section in
            if section.title == DevicesListPlan.changesTitle {
                changesSection(section)
            } else if !section.rows.isEmpty {
                Section {
                    ForEach(section.rows) { row($0) }
                } header: {
                    if !section.title.isEmpty { Text(section.title).accessibilityAddTraits(.isHeader) }
                }
            }
        }
    }

    /// The latest scan's changes, with the way to the full history in its first row.
    private func changesSection(_ section: DevicesListPlan.Section) -> some View {
        let latest = lanInventory.latestEntry
        let hidden = (latest?.events.count ?? 0) - section.rows.count
        return Section {
            NavigationLink(value: ChangesLink()) {
                AdaptiveRow(spacing: 8) {
                    Text(section.title).font(.body.weight(.semibold)).accessibilityAddTraits(.isHeader)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Text("See all").font(.body).foregroundStyle(AppColors.infoText)
                }
                .frame(minHeight: 44)
            }
            ForEach(section.rows) { row in
                if case .change(let event) = row { LANChangeLink(event: event) }
            }
        } footer: {
            Text((hidden > 0 ? "\(hidden) more in See all. " : "") + ChangeHistoryText.footer(for: latest))
        }
    }

    @ViewBuilder private func lanRow(_ row: DevicesListPlan.Row) -> some View {
        if case .savedLAN(let record, let maybeLive, let otherNetwork) = row {
            ZStack {
                LANSavedRowView(record: record, maybeLive: maybeLive, otherNetwork: otherNetwork)
                NavigationLink(value: SavedRecordLink(id: record.id)) { EmptyView() }.opacity(0)
            }
            .deleteSwipes(delete(record.offlineTitle, asksFirst: record.isEdited) { lanInventory.forget(recordID: record.id) }, isEnabled: lanInventory.isWritable)
        } else if case .lan(let device) = row {
            let findings = securityVM.findings.filter { $0.deviceID == device.id }
            let isOwnPhone = device.isOwnPhone(ownKeys: scanVM.ownAddressMatchKeys)
            ZStack {
                DeviceRowView(model: DeviceRowModel(device: device, findings: findings,
                                                    isOwnPhone: isOwnPhone))
                NavigationLink(destination: DeviceDetailView(device: device)) { EmptyView() }.opacity(0)
            }
            .swipeActions(edge: .leading, allowsFullSwipe: false) {
                Button { editingDevice = device } label: { Label("Edit", systemImage: "pencil") }
                    .tint(AppColors.info)
                // This phone is always listed, so it has no Delete.
                if !isOwnPhone { deleteLive(device) }
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) { if !isOwnPhone { deleteLive(device) } }
        }
    }

    private func deleteLive(_ device: DiscoveredDevice) -> some View {
        delete(device.shownName, asksFirst: device.saved?.isEdited == true) { lanInventory.deleteDevice(rowID: device.id) }
            .disabled(!lanInventory.isWritable)
    }

    /// Deletes at once, or asks first when the user saved something for the device.
    private func delete(_ name: String, asksFirst: Bool, action: @escaping () -> Void) -> DeleteSwipeButton {
        DeleteSwipeButton(asksFirst: asksFirst) {
            if asksFirst { pendingDelete = PendingDelete(name: name, action: action) } else { action() }
        }
    }

    private func savedRow(_ entry: BLESavedDevice) -> some View {
        BLESavedDeviceRowView(
            device: entry,
            mergeTargets: bluetoothVM.saved.filter { $0.id != entry.id },
            onForget: { bluetoothVM.forgetSaved(entry.id) },
            onMerge: { target in bluetoothVM.mergeSaved(entry.id, into: target) })
            .deleteSwipes(delete(entry.displayName, asksFirst: true) { bluetoothVM.forgetSaved(entry.id) })
    }

    // MARK: Requests

    private var requestsList: some View {
        List {
            Section { filterPicker }
            TabBanners(tab: .devices)
            RequestsHomeSections(open: { openRequest = $0 }, showProTools: { export.sheet = .proTools })
        }
        .listStyle(.insetGrouped)
        .contentMargins(.top, 8, for: .scrollContent)
        .listSectionSpacing(.compact)
        .requestEditor($openRequest)
    }

    // MARK: Bluetooth list, status line and prompts

    /// The Bluetooth filter is a List so rows can swipe: right adds to Devices, left removes from the list.
    @ViewBuilder private var bluetoothList: some View {
        // The one tick for every row; a TimelineView inside each List cell kept the main thread busy, so the list could not scroll.
        TimelineView(.periodic(from: .now, by: 5)) { context in
            let plan = DevicesListPlan.make(filter: .bluetooth, devices: scanVM.devices, peripherals: bluetoothVM.peripherals,
                                            saved: bluetoothVM.saved, now: context.date)
            let state = accessState
            List {
                Section {
                    filterPicker
                    if state == .ready {
                        scanStatusLine(now: context.date).clearListRow()
                    } else {
                        BluetoothAccessView(state: state, onAllow: { bluetoothVM.allowAndScan() }).clearListRow()
                    }
                }
                TabBanners(tab: .devices)

                if plan.isEmpty {
                    Section { emptyState.clearListRow() }
                } else {
                    sections(of: plan) { bluetoothRow($0, now: context.date) }
                }

                if state == .ready {
                    // Draws only the footer in the ready state, so the privacy note shows in every state.
                    BluetoothAccessView(state: .ready, onAllow: {}).clearListRow()
                }
            }
            .listStyle(.insetGrouped)
            .contentMargins(.top, 8, for: .scrollContent)
            .listSectionSpacing(.compact)
            .contentMargins(.bottom, 88, for: .scrollContent)
            .animation(.default, value: plan.sections.flatMap(\.rows).map(\.id))
        }
    }

    @ViewBuilder private func bluetoothRow(_ row: DevicesListPlan.Row, now: Date) -> some View {
        switch row {
        case .peripheral(let p):
            let canAdd = p.savedID == nil
            ZStack {
                BLEPeripheralRowView(peripheral: p, now: now, onAdd: canAdd ? { bluetoothVM.addToDevices(p.id) } : nil)
                // The system chevron is hidden; the row draws its own.
                NavigationLink(destination: BLEPeripheralDetailView(peripheralID: p.id)) { EmptyView() }.opacity(0)
            }
            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                if canAdd {
                    Button { bluetoothVM.addToDevices(p.id) } label: { Label("Add", systemImage: "plus.circle") }
                        .tint(AppColors.info)
                }
                deleteBluetooth(p)
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: canAdd) { deleteBluetooth(p) }
        case .saved(let entry):
            savedRow(entry)
        case .lan, .savedLAN, .change:
            EmptyView()
        }
    }

    private func deleteBluetooth(_ p: BLEPeripheral) -> some View {
        let saved = p.savedID.flatMap { id in bluetoothVM.saved.first { $0.id == id } }
        return delete(saved?.displayName ?? p.displayName, asksFirst: p.savedID != nil) {
            if let id = p.savedID { bluetoothVM.forgetSaved(id) }
            bluetoothVM.removeFromList(p.id)
        }
    }

    /// A spinner with the running scan's count; after a scan, the listed count and the scan time. Nothing before the first scan.
    @ViewBuilder private func scanStatusLine(now: Date) -> some View {
        if bluetoothVM.isScanning {
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text(Self.scanningText(found: bluetoothVM.seenThisScanCount))
            }
            .font(.body).foregroundColor(.secondary)
            .accessibilityElement(children: .combine)
        } else if let summary = bluetoothVM.lastScanSummary {
            let nearby = BluetoothViewModel.nearbyCount(peripherals: bluetoothVM.peripherals, now: now)
            // Zero is said by the empty state instead.
            if nearby > 0 {
                Text(Self.idleText(nearby: nearby, scannedAt: summary.scannedAt))
                    .font(.body).foregroundColor(.secondary)
                    .accessibilityLabel(BluetoothStatus.accessibilityLabel(nearby: nearby, scannedAt: summary.scannedAt))
            }
        }
    }

    /// Counts only rows heard in this scan, so rows kept from an earlier scan are not "found" again.
    static func scanningText(found: Int) -> String { "Scanning · \(found) found" }

    static func idleText(nearby: Int, scannedAt: Date) -> String {
        "\(nearby) nearby · Last scan \(scannedAt.formatted(date: .omitted, time: .shortened))"
    }

    /// Floating scan control: starts a 25 second scan, or stops the running one.
    private var scanButton: some View {
        let scanning = bluetoothVM.isScanning
        return Button {
            if scanning { bluetoothVM.stopScan(reason: .user) } else { bluetoothVM.startScanIfAuthorized() }
        } label: {
            ZStack {
                if scanning {
                    ProgressView().tint(.white).scaleEffect(1.5)
                    Image(systemName: "stop.fill").font(.caption.weight(.bold))
                } else {
                    Image(systemName: BluetoothSymbol.name).font(.title2.weight(.semibold))
                        // The circle has a fixed size, so its symbol stops growing with it.
                        .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                }
            }
            .foregroundColor(.white)
            .frame(width: 56, height: 56)
            .background(Circle().fill(AppColors.info))
            .shadow(color: .black.opacity(0.25), radius: 6, y: 3)
        }
        .padding(.trailing, 20).padding(.bottom, 16)
        .sensoryFeedback(.impact, trigger: scanning)
        .accessibilityLabel(scanning ? "Stop Bluetooth scan" : "Scan Bluetooth")
        .accessibilityValue(scanning ? "Scanning, \(bluetoothVM.seenThisScanCount) found" : "")
        .accessibilityHint(scanning ? "" : "Listens for nearby Bluetooth advertisements for 25 seconds")
    }

    @ViewBuilder private var emptyState: some View {
        switch filter {
        case .lan:
            ScanEmptyState(symbol: "magnifyingglass", title: "No devices yet", text: "Scan to find the devices on your network.")
        case .bluetooth:
            if accessState == .ready, !bluetoothVM.isScanning {
                Text(bluetoothVM.hasScannedThisSession ? "No Bluetooth devices nearby." : "Tap the Bluetooth button to list nearby devices.")
                    .foregroundColor(.secondary).padding(20)
            }
        case .requests:
            EmptyView()
        }
    }
}

/// Red either way; without the destructive role the row stays in place while the question is open.
private struct DeleteSwipeButton: View {
    let asksFirst: Bool
    let action: () -> Void

    var body: some View {
        Button("Delete", systemImage: "trash", role: asksFirst ? nil : .destructive, action: action).tint(.red)
    }
}

private extension View {
    /// Delete on both sides of a row, for either swipe direction.
    func deleteSwipes(_ button: DeleteSwipeButton, isEnabled: Bool = true) -> some View {
        swipeActions(edge: .leading, allowsFullSwipe: false) { button.disabled(!isEnabled) }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) { button.disabled(!isEnabled) }
    }
}

/// What VoiceOver says for the idle Bluetooth line; the count comes from advertisements and never joins the LAN device count.
enum BluetoothStatus {
    static func accessibilityLabel(nearby: Int, scannedAt: Date) -> String {
        "\(nearby) Bluetooth \(nearby == 1 ? "device" : "devices") nearby, from advertisements. "
            + "Last scan \(scannedAt.formatted(date: .omitted, time: .shortened))"
    }
}
