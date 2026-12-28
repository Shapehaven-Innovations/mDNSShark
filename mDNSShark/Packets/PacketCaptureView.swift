// mDNSShark/Packets/PacketCaptureView.swift
import SwiftUI
import HTTPExchange

struct PacketCaptureView: View {
    @EnvironmentObject private var captureManager: PacketCaptureManager
    @EnvironmentObject private var coordinator: AppCoordinator

    var body: some View {
        PacketCaptureScreen(captureManager: captureManager, coordinator: coordinator)
    }
}

struct PacketCaptureScreen: View {
    @ObservedObject var captureManager: PacketCaptureManager
    @ObservedObject private var exchanges: ExchangeStore
    @StateObject private var actions: ExchangeActions
    private let coordinator: AppCoordinator
    @State private var selectedProtocol: String
    @State private var decryptedOnly: Bool
    @State private var showWarning = false
    @State private var showExportError = false
    @State private var showDeleteConfirm = false
    @State private var showingBluetoothLog = false
    @ObservedObject private var purchase = PurchaseManager.shared
    @State private var showPaywall = false
    @State private var showHARChoice = false
    @State private var searchText: String
    @StateObject private var search = TrafficSearch()
    private let protocols = PacketCaptureChip.all

    init(captureManager: PacketCaptureManager, coordinator: AppCoordinator, chip: String = "All", decryptedOnly: Bool = false,
         searchText: String = "") {
        _selectedProtocol = State(initialValue: chip)
        _decryptedOnly = State(initialValue: decryptedOnly)
        _searchText = State(initialValue: searchText)
        self.captureManager = captureManager
        self.coordinator = coordinator
        exchanges = captureManager.exchanges
        _actions = StateObject(wrappedValue: ExchangeActions(store: captureManager.exchanges) { coordinator.noteSuccess(.share) })
    }

    private var filtered: [PacketModel] {
        if isSearching { return search.shown(for: searchScope)?.packets ?? [] }
        return captureManager.packets.filtered(byChip: selectedProtocol, decryptedOnly: decryptedOnly)
    }

    private var isSearching: Bool { !SearchQuery(searchText).terms.isEmpty }

    /// A capture made without recording has no exchanges; its decrypted requests are then listed as entries.
    private var showsExchanges: Bool { decryptedOnly && !exchanges.rows.isEmpty }

    /// Nil until the first result of a search is ready.
    private var shownExchanges: [ExchangeStore.Row]? { isSearching ? search.shown(for: searchScope)?.rows : exchanges.rows }

    private var searchScope: TrafficSearch.Scope {
        .init(text: searchText, chip: selectedProtocol, decryptedOnly: decryptedOnly, exchanges: showsExchanges)
    }

    private struct SearchKey: Equatable {
        let scope: TrafficSearch.Scope, count: Int, first: UUID?
    }

    private var searchKey: SearchKey {
        showsExchanges ? SearchKey(scope: searchScope, count: exchanges.rows.count, first: exchanges.rows.first?.id)
            : SearchKey(scope: searchScope, count: captureManager.packets.count, first: captureManager.packets.first?.id)
    }

    private func startSearch() {
        search.update(isSearching ? .init(scope: searchScope, packets: captureManager.packets, rows: exchanges.rows) : nil)
    }

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                // Fixed above the list, so Stop stays in reach while packets arrive.
                captureBar
                chips
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        TabBannerCards(tab: .packets)
                        if selectedProtocol == "TCP" {
                            Picker("TCP entries", selection: $decryptedOnly) {
                                Text("All TCP").tag(false)
                                Text("Decrypted").tag(true)
                            }
                            .pickerStyle(.segmented)
                            .padding(.horizontal, 16)
                        }
                        if !purchase.hasAccess && !purchase.paywallCardDismissed { paywallCard }
                        if showsExchanges { exchangeList } else { frames }
                    }
                    .padding(.vertical, 8)
                }
            }
            .background(Color(.systemGroupedBackground))
            .titleRow(.packets)
            .searchable(text: $searchText, placement: .navigationBarDrawer(displayMode: .always), prompt: "Search traffic")
            .autocorrectionDisabled()
            .textInputAutocapitalization(.never)
            .onChange(of: searchKey, initial: true) { startSearch() }
            .sheet(isPresented: $showWarning) {
                CaptureWarningSheet(
                    onConfirm: { captureManager.startCapture() },
                    isPresented: $showWarning
                )
                .presentationDetents([PresentationDetent.medium])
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
            showHARChoice = false
        }
        .modifier(ExchangeActionsHost(actions: actions))
        .sheet(isPresented: $showPaywall) {
            PaywallView(purchase: purchase)
        }
    }

    // MARK: - Fixed controls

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
                    .font(.subheadline.weight(.semibold))
                    .frame(minHeight: 30)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .tint(captureManager.isCapturing ? AppColors.Badge.critical : AppColors.Badge.info)
            Spacer(minLength: 0)
            if captureManager.hasCapture && !captureManager.isCapturing {
                exportButton
                Button { showDeleteConfirm = true } label: { Image(systemName: "trash").font(.title3).tapTarget() }
                    .foregroundStyle(captureManager.isTunnelDisconnected ? AppColors.criticalText : .secondary)
                    .accessibilityLabel("Delete Capture")
                    // Wait for .disconnected so the extension can't rewrite capture-meta.json after deletion.
                    .disabled(!captureManager.isTunnelDisconnected)
            }
        }
        // The bar never scrolls, so it is capped to leave room for packets.
        .dynamicTypeSize(...DynamicTypeSize.accessibility1)
        .padding(.horizontal, 16).padding(.top, 8)
    }

    private var chips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(protocols, id: \.self) { name in
                    let active = selectedProtocol == name
                    chip(active: active) { Text(name) } action: {
                        selectedProtocol = name
                        if name != "TCP" { decryptedOnly = false }
                    }
                    .accessibilityAddTraits(active ? .isSelected : [])
                }
                // Opens the separate advertisement log; it is not a protocol filter.
                chip(active: false) { Label("Bluetooth", systemImage: BluetoothSymbol.name) } action: { showingBluetoothLog = true }
            }
            .padding(.horizontal, 16)
        }
        .dynamicTypeSize(...DynamicTypeSize.accessibility1)
    }

    private func chip(active: Bool, @ViewBuilder label: () -> some View, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            label()
                .font(.footnote.weight(active ? .semibold : .regular))
                .padding(.horizontal, 12).padding(.vertical, 6)
                .background(active ? AppColors.Badge.info : Color(.tertiarySystemFill), in: Capsule())
                .foregroundStyle(active ? Color.white : .primary)
                .tapTarget()
        }
        .buttonStyle(.plain)
    }

    // MARK: - Requests and responses

    @ViewBuilder private var exchangeList: some View {
        if let shownExchanges { exchangeList(shownExchanges) } else { searchProgress }
    }

    private var searchProgress: some View {
        ProgressView().frame(maxWidth: .infinity).padding(.top, 40).accessibilityLabel("Searching")
    }

    private func exchangeList(_ shown: [ExchangeStore.Row]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            caption(PacketSearch.exchangeCaption(shown: shown.count, of: exchanges.rows.count, isSearching: isSearching))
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

    private func caption(_ text: String) -> some View {
        Text(verbatim: text).font(.footnote).foregroundStyle(.secondary).padding(.horizontal, 32)
    }

    @ViewBuilder private var exportButton: some View {
        let label = Image(systemName: "square.and.arrow.up").font(.title3).tapTarget()
        if exchanges.rows.isEmpty {
            Button { exportPCAP() } label: { label }.accessibilityLabel("Export")
        } else {
            Menu {
                Button("Export PCAP") { exportPCAP() }
                Button(purchase.hasAccess ? "Export HAR…" : "Export HAR, TLS plan") {
                    if purchase.hasAccess { showHARChoice = true } else { showPaywall = true }
                }
                .disabled(harRows == nil)
            } label: { label }
            .accessibilityLabel("Export")
            // An alert, because iOS 27 opens a confirmation dialog away from the button.
            .alert("Export HAR", isPresented: $showHARChoice) {
                Button("Full (headers, cookies and bodies)") { exportHAR(.full) }
                Button("Metadata only (no header or query values, no bodies)") { exportHAR(.metadataOnly) }
                Button("Cancel", role: .cancel) {}
            } message: {
                let count = harRows?.count ?? 0
                Text("\(count) \(count == 1 ? "request" : "requests"). A full HAR contains cookies and tokens from the captured apps. Share it only with people you trust.")
            }
        }
    }

    /// What the search found, else everything; nil while the search for the current text still runs.
    private var harRows: [ExchangeStore.Row]? { showsExchanges && isSearching ? search.exact(for: searchScope)?.rows : exchanges.rows }

    private func exportHAR(_ detail: HARDetail) {
        if let harRows { actions.exportHAR(harRows, detail: detail, name: "requests") }
    }

    // MARK: - Packets

    @ViewBuilder private var frames: some View {
        if captureManager.isRestoring, captureManager.packets.isEmpty {
            ProgressView("Loading the last capture…").frame(maxWidth: .infinity).padding(.top, 40)
        } else if isSearching, search.shown(for: searchScope) == nil {
            searchProgress
        } else if filtered.isEmpty {
            if isSearching { ContentUnavailableView("No entries match.", systemImage: "waveform") } else { emptyState }
        } else {
            packetList
        }
    }

    private var packetList: some View {
        VStack(alignment: .leading, spacing: 8) {
            caption(isSearching ? "\(filtered.count) of \(captureManager.packets.count) entries match"
                    : "\(captureManager.isCapturing ? "Capturing" : "Capture stopped") · \(filtered.count) \(filtered.count == 1 ? "packet" : "packets")")
            // Lazy, because a capture can hold thousands of packets.
            LazyVStack(spacing: 0) {
                ForEach(filtered) { packet in
                    NavigationLink(destination: PacketDetailView(packet: packet)) { PacketRowView(packet: packet) }
                        .buttonStyle(.plain)
                    Divider().padding(.leading, 16)
                }
            }
            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
            .padding(.horizontal, 16)
        }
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
        return captureManager.isCapturing ? nil : "Start a capture to see this iPhone's traffic."
    }

    /// The TLS Inspection offer above the packets. Hidden for good once closed, including after relaunches.
    private var paywallCard: some View {
        CardView(padding: 12) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .top, spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("See what's inside HTTPS").font(.subheadline.weight(.semibold))
                        Text("Decrypt and inspect HTTPS on this device.").font(.footnote).foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Button { purchase.paywallCardDismissed = true } label: {
                        Image(systemName: "xmark").font(.footnote.weight(.semibold)).foregroundStyle(.secondary).tapTarget()
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("Hide")
                }
                Button { showPaywall = true } label: { Text("See plans").font(.subheadline.weight(.semibold)).tapTarget() }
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

/// Quick-filter chips on the Packet Capture tab, in display order.
enum PacketCaptureChip {
    static let all = ["All", "TCP", "UDP", "DNS", "mDNS", "Other"]
    static let tcpProtocols: Set<String> = ["TCP", "HTTP", "HTTPS"]
    static let knownProtocols: Set<String> = ["TCP", "UDP", "DNS", "mDNS", "HTTPS", "HTTP", "ICMP"]
}

extension Array where Element == PacketModel {
    /// Applies a chip from `PacketCaptureChip.all`; `decryptedOnly` then narrows the result to decrypted HTTPS requests, which only the TCP chip offers.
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
}
