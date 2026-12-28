// mDNSShark/Packets/PacketCaptureView.swift
import SwiftUI

struct PacketCaptureView: View {
    @EnvironmentObject var captureManager: PacketCaptureManager
    @EnvironmentObject private var coordinator: AppCoordinator
    @State private var selectedProtocol = "All"
    @State private var decryptedOnly = false
    @State private var showWarning = false
    @State private var showExportError = false
    @State private var showDeleteConfirm = false
    @State private var showingBluetoothLog = false
    @ObservedObject private var purchase = PurchaseManager.shared
    @State private var showPaywall = false
    private let protocols = PacketCaptureChip.all

    private var filtered: [PacketModel] {
        captureManager.packets.filtered(byChip: selectedProtocol, decryptedOnly: decryptedOnly)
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
                        if filtered.isEmpty { emptyState } else { packetList }
                    }
                    .padding(.vertical, 8)
                }
            }
            .background(Color(.systemGroupedBackground))
            .titleRow(.packets)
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
                Text("This permanently removes the captured packets, pcap file, and capture metadata from this device.")
            }
        }
        // On the stable NavigationStack, not the card: the card disappears once access is
        // granted, which would tear the sheet down mid-presentation. Kept off the VStack
        // that hosts the other sheets so each presentation has its own host view.
        .onLinkArrival {
            showWarning = false
            showingBluetoothLog = false
            showPaywall = false
        }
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
                Button { exportPCAP() } label: { Image(systemName: "square.and.arrow.up").font(.title3).tapTarget() }
                    .accessibilityLabel("Export")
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

    // MARK: - Packets

    private var packetList: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(verbatim: "\(captureManager.isCapturing ? "Capturing" : "Capture stopped") · \(filtered.count) \(filtered.count == 1 ? "packet" : "packets")")
                .font(.footnote).foregroundStyle(.secondary)
                .padding(.horizontal, 32)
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
        ContentUnavailableView {
            Label(captureManager.isCapturing ? "Waiting for packets…" : "No packets", systemImage: "waveform")
        } description: {
            if let emptyText { Text(emptyText) }
        } actions: {
            if decryptedOnly && !purchase.hasAccess {
                Button("See plans") { showPaywall = true }.buttonStyle(.borderedProminent).controlSize(.large)
            } else if !captureManager.isCapturing {
                Button("Start capture") { showWarning = true }.buttonStyle(.borderedProminent).controlSize(.large)
            }
        }
    }

    private var emptyText: String? {
        if selectedProtocol == "mDNS" {
            return MDNSEmptyState.text(isCapturing: captureManager.isCapturing,
                                       filterOn: SharedSettings.captureFilterProtocols.contains("mDNS"),
                                       listenerStatus: SharedSettings.mdnsListenerStatus)
        }
        if decryptedOnly {
            return "Decrypted HTTPS requests appear here only while TLS Inspection is enabled in Settings and the mDNSShark CA certificate is installed and trusted on this device. Domains on the Bypass List are relayed without decryption."
        }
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

        var items: [Any] = [tmp]
        if fm.fileExists(atPath: urls.meta.path) {
            let metaTmp = fm.temporaryDirectory.appendingPathComponent("\(stem)-meta.json")
            try? fm.removeItem(at: metaTmp)
            if (try? fm.copyItem(at: urls.meta, to: metaTmp)) != nil {
                items.append(metaTmp)
            }
        }

        SharePresenter.share(items) { if $0 { coordinator.noteSuccess(.share) } }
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
