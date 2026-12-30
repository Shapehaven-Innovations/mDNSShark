// mDNSShark/Packets/PacketCaptureView.swift
import SwiftUI
import HTTPExchange

struct PacketCaptureView: View {
    @EnvironmentObject private var captureManager: PacketCaptureManager
    @EnvironmentObject private var coordinator: AppCoordinator

    var body: some View {
        PacketCaptureScreen(captureManager: captureManager, coordinator: coordinator, requestedSearch: coordinator.navigation.packetsSearch)
    }
}

/// The two halves of the Packets tab.
enum PacketsSegment: String, CaseIterable, Identifiable {
    case traffic = "Traffic", requests = "Requests"
    var id: String { rawValue }
}

struct PacketCaptureScreen: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @ObservedObject var captureManager: PacketCaptureManager
    @ObservedObject private var exchanges: ExchangeStore
    @StateObject private var packetDevices: PacketDevicesSource
    @StateObject private var actions: ExchangeActions
    /// A search another tab asked for.
    private let requestedSearch: String?
    private let coordinator: AppCoordinator
    @State private var segment: PacketsSegment
    @State private var openRequest: RequestOpening?
    @State private var selectedProtocol: String
    @State private var decryptedOnly: Bool
    @State private var showWarning = false
    @State private var showExportError = false
    @State private var showDeleteConfirm = false
    @State private var showingBluetoothLog = false
    @ObservedObject private var purchase = PurchaseManager.shared
    @State private var showPaywall = false
    @State private var showToolkit = false
    @State private var searchText: String
    @StateObject private var search = TrafficSearch()
    @AppStorage("hideOwnScanTraffic") private var hideOwnScan = false

    init(captureManager: PacketCaptureManager, coordinator: AppCoordinator, chip: String = "All", decryptedOnly: Bool = false,
         searchText: String = "", segment: PacketsSegment = .traffic,
         requestedSearch: String? = nil) {
        self.requestedSearch = requestedSearch
        _segment = State(initialValue: segment)
        _selectedProtocol = State(initialValue: chip)
        _decryptedOnly = State(initialValue: decryptedOnly)
        _searchText = State(initialValue: searchText)
        self.captureManager = captureManager
        self.coordinator = coordinator
        exchanges = captureManager.exchanges
        _packetDevices = StateObject(wrappedValue: PacketDevicesSource(scan: coordinator.networkScanViewModel, inventory: coordinator.lanInventory,
                                                                       capture: captureManager))
        _actions = StateObject(wrappedValue: ExchangeActions(store: captureManager.exchanges) { coordinator.noteSuccess(.share) })
    }

    private typealias Listed = (packets: [PacketModel], hiddenScan: Int)

    private var listed: Listed {
        // Empty at once after a delete, while the last result is still there.
        if captureManager.packets.isEmpty { return ([], 0) }
        if listsInBackground {
            let found = search.shown(for: searchScope)
            return (found?.packets ?? [], found?.hiddenScan ?? 0)
        }
        return captureManager.packets.listed(byChip: selectedProtocol, decryptedOnly: decryptedOnly, hiding: nil)
    }

    /// Going through a large capture takes a moment, so a search or the scan filter runs off the main thread.
    private var listsInBackground: Bool { isSearching || (hidesScan && !showsExchanges) }

    /// Without known probes the switch cannot work, so nothing is hidden.
    private var hidesScan: Bool { hideOwnScan && ScanTrafficLedger.shared.hasProbes }
    private var scanFilter: ScanTrafficFilter? { hidesScan ? ScanTrafficLedger.shared.filter() : nil }

    private var isSearching: Bool { !SearchQuery(searchText).terms.isEmpty }

    /// A capture made without recording has no exchanges; its decrypted requests are then listed as entries.
    private var showsExchanges: Bool { decryptedOnly && !exchanges.rows.isEmpty }

    /// Nil until the first result of a search is ready.
    private var shownExchanges: [ExchangeStore.Row]? { isSearching ? search.shown(for: searchScope)?.rows : exchanges.rows }

    private var searchScope: TrafficSearch.Scope {
        .init(text: searchText, chip: selectedProtocol, decryptedOnly: decryptedOnly, exchanges: showsExchanges,
              hidesScan: hidesScan)
    }

    private struct SearchKey: Equatable {
        let scope: TrafficSearch.Scope, count: Int, first: UUID?
    }

    private var searchKey: SearchKey {
        showsExchanges ? SearchKey(scope: searchScope, count: exchanges.rows.count, first: exchanges.rows.first?.id)
            : SearchKey(scope: searchScope, count: captureManager.packets.count, first: captureManager.packets.first?.id)
    }

    private func startSearch() {
        search.update(listsInBackground ? .init(scope: searchScope, packets: captureManager.packets, rows: exchanges.rows,
                                          scanFilter: scanFilter) : nil)
    }

    var body: some View {
        // Made once per update, because a filter goes through the whole capture.
        let listed = segment == .traffic && !showsExchanges ? listed : ([], 0)
        return NavigationStack {
            Group {
                switch segment {
                case .traffic: traffic(listed)
                case .requests: requests
                }
            }
            // Fixed above both lists, so Stop stays in reach while packets arrive. An inset, so the list still reaches the
            // navigation bar and pulling it down shows the search field.
            .safeAreaInset(edge: .top, spacing: 0) { controls(listed) }
            .background(Color(.systemGroupedBackground))
            .titleRow(.packets)
            .onChange(of: searchKey, initial: true) { startSearch() }
            .onChange(of: requestedSearch, initial: true) {
                guard let requestedSearch else { return }
                segment = .traffic
                showConnection(requestedSearch)
                coordinator.navigation.packetsSearchShown()
            }
            .sheet(isPresented: $showWarning) {
                CaptureWarningSheet(
                    onConfirm: {
                        coordinator.clearTLSError()
                        captureManager.startCapture()
                    },
                    isPresented: $showWarning
                )
                .presentationDetents([.medium, .large])
            }
            .sheet(isPresented: $showingBluetoothLog) {
                BLEAdvertisementLogView()
            }
            .alert("Export Failed", isPresented: $showExportError) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("No capture file found. Run a capture session first.")
            }
            .confirmationDialog("Delete Capture?", isPresented: $showDeleteConfirm, titleVisibility: .visible) {
                Button("Delete Capture", role: .destructive) {
                    captureManager.deleteCapture()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This permanently removes the captured packets, recorded requests and responses, pcap file, and capture metadata from this device.")
            }
        }
        // On the stable NavigationStack, not the card: the card disappears once access is
        // granted, which would tear the sheet down mid-presentation. Kept off the VStack
        // that hosts the other sheets so each presentation has its own host view.
        .onLinkArrival {
            showWarning = false
            showingBluetoothLog = false
            showPaywall = false
            showToolkit = false
        }
        .modifier(ExchangeActionsHost(actions: actions))
        .sheet(isPresented: $showToolkit) { PaywallView(purchase: purchase, context: .toolkit) }
        .sheet(isPresented: $showPaywall) {
            PaywallView(purchase: purchase)
        }
    }

    private func traffic(_ listed: Listed) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                TabBannerCards(tab: .packets)
                if !purchase.hasAccess && !purchase.paywallCardDismissed { paywallCard }
                if showsExchanges { exchangeList } else { frames(listed) }
            }
            .padding(.vertical, 8)
        }
        // The keyboard covers the tab bar, so it leaves as soon as the results are read.
        .scrollDismissesKeyboard(.immediately)
        // Hides on scroll when it is empty; a search that is on stays in sight. At accessibility sizes a field that hides is
        // drawn too low for its text, so it stays too.
        .searchable(text: $searchText, placement: .navigationBarDrawer(displayMode: isSearching || dynamicTypeSize.isAccessibilitySize ? .always : .automatic), prompt: "Search traffic")
        .autocorrectionDisabled()
        .textInputAutocapitalization(.never)
    }

    private var requests: some View {
        List {
            TabBanners(tab: .packets)
            RequestsHomeSections(open: { openRequest = $0 }, showToolkit: { showToolkit = true })
        }
        .listStyle(.insetGrouped)
        .contentMargins(.top, 8, for: .scrollContent)
        .listSectionSpacing(.compact)
        .requestEditor($openRequest)
    }

    // MARK: - Fixed controls

    private func controls(_ listed: Listed) -> some View {
        VStack(spacing: 0) {
            Picker("Show", selection: $segment) {
                ForEach(PacketsSegment.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, 16).padding(.top, 8)
            captureBar
            if segment == .traffic { countLine(listed) }
        }
        .background(Color(.systemGroupedBackground))
    }

    private var captureBar: some View {
        HStack(spacing: 8) {
            Button {
                if captureManager.isCapturing {
                    captureManager.stopCapture()
                    coordinator.noteSuccess(.captureStopped(packets: captureManager.packets.count))
                } else {
                    showWarning = true
                }
            } label: {
                Label(captureManager.isCapturing ? "Stop capture" : "Start capture",
                      systemImage: captureManager.isCapturing ? "stop.fill" : "record.circle")
                    .font(.body.weight(.semibold))
                    .frame(minHeight: 30)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .tint(captureManager.isCapturing ? AppColors.Badge.critical : AppColors.Badge.info)
            Spacer(minLength: 0)
            if segment == .requests {
                Button { openRequest = .new } label: { Image(systemName: "plus.circle.fill").font(.title3).tapTarget() }
                    .accessibilityLabel("New request")
            } else if canFilterScan || canExport {
                moreMenu
            }
        }
        // The bar never scrolls, so it is capped to leave room for packets.
        .dynamicTypeSize(...DynamicTypeSize.accessibility1)
        .padding(.horizontal, 16).padding(.top, 8)
    }

    private var canFilterScan: Bool { !captureManager.packets.isEmpty && !showsExchanges }
    private var canExport: Bool { captureManager.hasCapture && !captureManager.isCapturing }

    private var moreMenu: some View {
        let canHide = ScanTrafficLedger.shared.hasProbes
        return Menu {
            if canFilterScan {
                Section {
                    Toggle("Hide my scan traffic", isOn: $hideOwnScan).disabled(!canHide)
                    // Short sentences, because a menu cuts text after three lines.
                    if canHide {
                        Text("Hides what this app scanned, for \(Int(ScanTrafficFilter.secondsAfterProbe)) seconds after each probe.")
                        Text("Exports stay complete.")
                    }
                    // Always shown, because a scan at launch turns the switch on for an older capture too.
                    Text("Scans from before this launch still show.")
                }
            }
            if canExport {
                Section {
                    Button("Export PCAP", systemImage: "square.and.arrow.up") { exportPCAP() }
                    if !exchanges.rows.isEmpty {
                        Button(purchase.hasAccess ? "Export HAR…" : PlanName.locked("Export HAR", by: PlanName.pro), systemImage: "square.and.arrow.up") {
                            if !purchase.hasAccess { showPaywall = true } else if let harRows { actions.askHAR(harRows, name: "requests") }
                        }
                        .disabled(harRows == nil)
                    }
                }
                Section {
                    Button("Delete Capture", systemImage: "trash", role: .destructive) { showDeleteConfirm = true }
                        // Wait for .disconnected so the extension can't rewrite capture-meta.json after deletion.
                        .disabled(!captureManager.isTunnelDisconnected)
                }
            }
        } label: {
            Image(systemName: "ellipsis.circle").font(.title3).tapTarget()
        }
        .accessibilityLabel("More")
        .accessibilityValue(hidesScan ? "Hiding my scan traffic" : "")
    }

    /// "3,279 packets" and the protocol menu.
    private func countLine(_ listed: Listed) -> some View {
        HStack(spacing: 8) {
            Text(verbatim: countText(listed)).foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: .leading)
            Menu {
                Picker("Protocol", selection: protocolChoice) {
                    ForEach(PacketCaptureChip.menu, id: \.self) { Text(PacketCaptureChip.title($0)).tag($0) }
                }
                // Opens the separate advertisement log; it is not a protocol filter.
                Section { Button("Bluetooth log") { showingBluetoothLog = true } }
            } label: {
                HStack(spacing: 4) {
                    Text(PacketCaptureChip.title(protocolChoice.wrappedValue))
                    Image(systemName: "chevron.up.chevron.down").font(.footnote.weight(.semibold))
                }
                .fixedSize()
                .tapTarget()
            }
            .accessibilityLabel("Protocol")
            .accessibilityValue(PacketCaptureChip.title(protocolChoice.wrappedValue))
        }
        .font(.body)
        .dynamicTypeSize(...DynamicTypeSize.accessibility1)
        .padding(.horizontal, 20)
    }

    private var protocolChoice: Binding<String> {
        Binding {
            decryptedOnly ? PacketCaptureChip.decrypted : selectedProtocol
        } set: { name in
            decryptedOnly = name == PacketCaptureChip.decrypted
            selectedProtocol = decryptedOnly ? "TCP" : name
        }
    }

    /// Empty while there is nothing to count or the first result is not ready.
    private func countText(_ listed: Listed) -> String {
        if showsExchanges {
            return shownExchanges.map { PacketSearch.exchangeCaption(shown: $0.count, of: exchanges.rows.count, isSearching: isSearching) } ?? ""
        }
        if captureManager.packets.isEmpty || (listsInBackground && search.shown(for: searchScope) == nil) { return "" }
        // The empty screen below says it.
        if listed.packets.isEmpty, listed.hiddenScan == 0, !isSearching { return "" }
        return PacketListHeader.text(shown: listed.packets.count, decrypted: listed.packets.count(where: \.isDecryptedRequest),
                                     total: captureManager.packets.count, hiddenScan: listed.hiddenScan, isSearching: isSearching)
    }

    // MARK: - Requests and responses

    @ViewBuilder private var exchangeList: some View {
        if let shownExchanges { exchangeList(shownExchanges) } else { searchProgress }
    }

    private var searchProgress: some View {
        ProgressView().frame(maxWidth: .infinity).padding(.top, 40).accessibilityLabel(isSearching ? "Searching" : "Filtering")
    }

    private func exchangeList(_ shown: [ExchangeStore.Row]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if shown.isEmpty {
                ContentUnavailableView("No entries match.", systemImage: "waveform")
            } else {
                LazyVStack(spacing: 0) {
                    ForEach(shown) { row in
                        NavigationLink(destination: ExchangeDetailView(row: row, store: exchanges, actions: actions)) { ExchangeRowView(model: row.model) }
                            .buttonStyle(.plain)
                            .contextMenu { ExchangeMenu(row: row, actions: actions) }
                        Divider().padding(.leading, 16)
                    }
                }
                .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
                .padding(.horizontal, 16)
            }
        }
    }

    /// What the search found, else everything; nil while the search for the current text still runs.
    private var harRows: [ExchangeStore.Row]? { showsExchanges && isSearching ? search.exact(for: searchScope)?.rows : exchanges.rows }

    // MARK: - Packets

    @ViewBuilder private func frames(_ listed: Listed) -> some View {
        if captureManager.isRestoring, captureManager.packets.isEmpty {
            ProgressView("Loading the last capture…").frame(maxWidth: .infinity).padding(.top, 40)
        } else if listsInBackground, !captureManager.packets.isEmpty, search.shown(for: searchScope) == nil {
            searchProgress
        } else if !listed.packets.isEmpty {
            packetList(listed.packets)
        } else if listed.hiddenScan > 0 {
            onlyScanTraffic(listed.hiddenScan)
        } else if isSearching {
            ContentUnavailableView("No entries match.", systemImage: "waveform")
        } else {
            emptyState
        }
    }

    private func onlyScanTraffic(_ count: Int) -> some View {
        ContentUnavailableView {
            Label(isSearching ? "No entries match." : "Only scan traffic", systemImage: "waveform")
        } description: {
            Text("\(count) \(count == 1 ? "packet" : "packets") from this app's own scan \(count == 1 ? "is" : "are") hidden.")
        } actions: {
            Button("Show scan traffic") { hideOwnScan = false }.buttonStyle(.bordered)
        }
    }

    /// Shows only these packets, by the search field, so clearing the field brings the list back.
    private func showConnection(_ search: String) {
        selectedProtocol = "All"
        decryptedOnly = false
        searchText = search
    }

    private func packetList(_ shown: [PacketModel]) -> some View {
        let devices = packetDevices.devices
        // Lazy, because a capture can hold thousands of packets.
        return LazyVStack(spacing: 0) {
            ForEach(shown) { packet in
                NavigationLink(destination: PacketDetailView(packet: packet, list: shown, names: captureManager.names, devices: devices,
                                                             openDevice: coordinator.showDevice, showConnection: showConnection)) {
                    PacketRowView(packet: packet, name: devices.device(of: packet)?.name ?? captureManager.names.name(of: packet))
                }
                .buttonStyle(.plain)
                Divider().padding(.leading, 16)
            }
        }
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
        .padding(.horizontal, 16)
    }

    private var emptyState: some View {
        // Made once per update, because it looks up the certificate in the keychain.
        let decrypted = decryptedOnly ? decryptedEmptyState : nil
        return ContentUnavailableView {
            Label(decrypted?.title ?? ( captureManager.isCapturing ? "Waiting for packets…" : "No packets"), systemImage: "waveform")
        } description: {
            if let text = emptyText(decrypted) { Text(text) }
        } actions: {
            if decryptedOnly && !purchase.hasAccess {
                Button("See plans") { showPaywall = true }.buttonStyle(.borderedProminent).controlSize(.large)
            } else if !captureManager.isCapturing {
                Button("Start capture") { showWarning = true }.buttonStyle(.borderedProminent).controlSize(.large)
            }
        }
    }

    private var decryptedEmptyState: DecryptedEmptyState {
        .make(isCapturing: captureManager.isCapturing, hasAccess: purchase.hasAccess, inspectionOn: SharedSettings.tlsInspectionEnabled,
              hasCertificate: KeychainStore.loadCACert() != nil, recordingOn: SharedSettings.exchangeRecordingEnabled)
    }

    private func emptyText(_ decrypted: DecryptedEmptyState?) -> String? {
        if selectedProtocol == "mDNS" {
            return MDNSEmptyState.text(isCapturing: captureManager.isCapturing,
                                       filterOn: SharedSettings.captureFilterProtocols.contains("mDNS"),
                                       listenerStatus: SharedSettings.mdnsListenerStatus)
        }
        if let decrypted { return decrypted.text }
        if captureManager.isCapturing { return nil }
        return captureManager.packets.isEmpty ? "Start a capture to see this iPhone's traffic." : "No packets of this kind in this capture."
    }

    /// The TLS Inspection offer above the packets. Hidden for good once closed, including after relaunches.
    private var paywallCard: some View {
        CardView(padding: 12) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .top, spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("See what's inside HTTPS").font(.body.weight(.semibold))
                        Text("TLS Inspection decrypts HTTPS on this device. Part of \(PlanName.pro).").font(.body).foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Button { purchase.paywallCardDismissed = true } label: {
                        Image(systemName: "xmark").font(.footnote.weight(.semibold)).foregroundStyle(.secondary).tapTarget()
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Hide")
                }
                Button { showPaywall = true } label: { Text("See plans").font(.body.weight(.semibold)).tapTarget() }
            }
        }
        .padding(.horizontal, 16)
    }

    private func exportPCAP() {
        guard let urls = captureManager.exportURLs() else {
            showExportError = true
            return
        }
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd-HHmmss"
        let stem = "mDNSShark-\(formatter.string(from: captureStartDate(metaURL: urls.meta)))"
        let fm = FileManager.default

        let tmp = fm.temporaryDirectory.appendingPathComponent("\(stem).pcap")
        try? fm.removeItem(at: tmp)
        try? fm.copyItem(at: urls.pcap, to: tmp)

        var items = [tmp]
        if fm.fileExists(atPath: urls.meta.path) {
            let metaTmp = fm.temporaryDirectory.appendingPathComponent("\(stem)-meta.json")
            try? fm.removeItem(at: metaTmp)
            if (try? fm.copyItem(at: urls.meta, to: metaTmp)) != nil {
                items.append(metaTmp)
            }
        }

        let shared = items
        Task {
            switch await SharePresenter.share(shared, removing: shared) {
            case .completed: coordinator.noteSuccess(.share)
            case .notShown: actions.notice = ExchangeActions.notShownText
            case .cancelled: break
            }
        }
    }

    // Names exports by capture start (meta captureStart, else first packet) so pcap and meta pair up.
    private func captureStartDate(metaURL: URL) -> Date {
        if let data = try? Data(contentsOf: metaURL),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let str = obj["captureStart"] as? String {
            let frac = ISO8601DateFormatter()
            frac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let d = ISO8601DateFormatter().date(from: str) ?? frac.date(from: str) { return d }
        }
        return captureManager.packets.first?.timestamp ?? Date()
    }
}

/// The protocol menu of the Packets tab, in display order.
enum PacketCaptureChip {
    static let all = ["All", "TCP", "UDP", "DNS", "mDNS", "Other"]
    /// The menu entry that shows only the decrypted requests among the TCP entries.
    static let decrypted = "Decrypted"
    static let menu = ["All", "TCP", decrypted, "UDP", "DNS", "mDNS", "Other"]
    static func title(_ name: String) -> String { name == "All" ? "All protocols" : name }
    static let tcpProtocols: Set<String> = ["TCP", "HTTP", "HTTPS"]
    static let knownProtocols: Set<String> = ["TCP", "UDP", "DNS", "mDNS", "HTTPS", "HTTP", "ICMP"]
}

extension Array where Element == PacketModel {
    /// Applies a chip from `PacketCaptureChip.all`; `decryptedOnly` then narrows the result to decrypted HTTPS requests, which the menu offers as an entry of its own.
    func filtered(byChip chip: String, decryptedOnly: Bool = false) -> [PacketModel] {
        let byChip: [PacketModel]
        switch chip {
        case "All":   byChip = self
        case "TCP":   byChip = filter { PacketCaptureChip.tcpProtocols.contains($0.protocolName) }
        case "UDP":   byChip = filter { $0.protocolName == "UDP" }
        case "Other": byChip = filter { !PacketCaptureChip.knownProtocols.contains($0.protocolName) }
        default:      byChip = filter { $0.protocolName == chip }
        }
        return decryptedOnly ? byChip.filter { $0.isDecryptedRequest } : byChip
    }

    /// The same list without this app's own scan, and how many packets that left out.
    func listed(byChip chip: String, decryptedOnly: Bool = false, hiding scan: ScanTrafficFilter?) -> (packets: [PacketModel], hiddenScan: Int) {
        let all = filtered(byChip: chip, decryptedOnly: decryptedOnly)
        guard let scan else { return (all, 0) }
        let shown = all.filter { !scan.hides($0) }
        return (shown, all.count - shown.count)
    }
}
