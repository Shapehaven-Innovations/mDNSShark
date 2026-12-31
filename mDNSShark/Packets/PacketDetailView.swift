// mDNSShark/Packets/PacketDetailView.swift
import SwiftUI

struct PacketDetailView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var packet: PacketModel
    private let list: [PacketModel]
    private let names: PacketNames
    private let devices: PacketDevices?
    private let openDevice: (UUID) -> Void
    private let showConnection: ((String) -> Void)?

    init(packet: PacketModel, list: [PacketModel] = [], names: PacketNames = PacketNames(), devices: PacketDevices? = nil,
         openDevice: @escaping (UUID) -> Void = { _ in }, showConnection: ((String) -> Void)? = nil) {
        _packet = State(initialValue: packet)
        self.list = list
        self.names = names
        self.devices = devices
        self.openDevice = openDevice
        self.showConnection = showConnection
    }

    static let proxiedNote = "The payload is what the server sent. Headers, sequence numbers, window size and timing are the relay's (stream-proxied, not wire-captured)."
    /// The packet itself does not record whether its connection was inspected.
    static let inspectedNote = "Stream-proxied, not wire-captured. If TLS Inspection was on, mDNSShark answered this handshake and encrypted these bytes itself, so they are not the server's; the decrypted request shows what the server sent. Without it, the payload is the server's."

    var body: some View {
        // Decoded once per update; a decrypted request's bytes are plain text, not a packet.
        let groups = packet.isDecryptedRequest ? [] : PacketFields.groups(HexDump.bytes(stored: packet.hexDump))
        let device = devices?.device(of: packet)
        return ScrollView {
            VStack(spacing: 16) {
                CardView {
                    VStack(alignment: .leading, spacing: 10) {
                        AdaptiveRow {
                            Text("Packet Summary").font(.body.weight(.semibold))
                                .frame(maxWidth: .infinity, alignment: .leading)
                            AppBadge(text: packet.protocolName,
                                     color: AppColors.PacketProtocol.color(for: packet.protocolName))
                        }
                        Divider()
                        if packet.isDecryptedRequest {
                            row("Decrypted request", packet.frameLabel)
                            row("After frame", "#\(packet.frameNumber)")
                        } else {
                            row("Frame", packet.frameLabel)
                        }
                        row("Timestamp",   packet.formattedTimestamp)
                        if let device { row("Device", device.name) }
                        if let name = names.name(of: packet) { row("Remote name", name) }
                        row("Source",      packet.sourceIP + (packet.sourcePort.map { ":\($0)" } ?? ""))
                        row("Destination", packet.destinationIP + (packet.destinationPort.map { ":\($0)" } ?? ""))
                        row("Protocol", protocolText(groups))
                        row("Length",      "\(packet.length) bytes")
                        if !packet.info.isEmpty { row("Info", packet.info) }
                        if (packet.isReconstructed || packet.hasRelayHeaders) && !packet.isDecryptedRequest {
                            VStack(alignment: .leading, spacing: 4) {
                                if packet.captureSource == .mdnsListener {
                                    Label("Headers Reconstructed", systemImage: "info.circle")
                                        .font(.body.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text("Received by the mDNS listener in the capture extension. " + MDNSListenerMeta.disclaimerSentence)
                                        .font(.body)
                                        .foregroundColor(.secondary)
                                } else if packet.isLocalDNSAnswer {
                                    Label("Answered on This Phone", systemImage: "info.circle")
                                        .font(.body.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text("This is a reverse lookup of a private address. mDNSShark answered it, so the DNS server above never received the question.")
                                        .font(.body)
                                        .foregroundColor(.secondary)
                                } else if packet.hasRelayHeaders {
                                    Label("Headers Reconstructed", systemImage: "info.circle")
                                        .font(.body.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text("The payload is what the server sent. mDNSShark wrote the IP and UDP headers, so TTL and identification are not from the wire.")
                                        .font(.body)
                                        .foregroundColor(.secondary)
                                } else {
                                    Label("Reconstructed Inbound", systemImage: "info.circle")
                                        .font(.body.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text(packet.sourcePort == 443 ? Self.inspectedNote : Self.proxiedNote)
                                        .font(.body)
                                        .foregroundColor(.secondary)
                                }
                            }
                            .padding(10)
                            .background(Color.orange.opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: Box.corner))
                        }
                    }
                }
                if let device {
                    Button { openDevice(device.id) } label: {
                        Label("Open device", systemImage: device.icon).frame(maxWidth: .infinity).tapTarget()
                    }
                    .buttonStyle(.bordered)
                }
                if let showConnection, let search = packet.connectionSearch {
                    Button {
                        showConnection(search)
                        dismiss()
                    } label: {
                        Label("Show this connection", systemImage: "line.3.horizontal.decrease").frame(maxWidth: .infinity).tapTarget()
                    }
                    .buttonStyle(.bordered)
                }
                ForEach(groups, id: \.self) { group in
                    TitledCard(title: group.title) {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(Array(group.fields.enumerated()), id: \.offset) { row($0.element.label, $0.element.value) }
                        }
                    }
                }
                if let text = packet.payloadText, !text.isEmpty {
                    TitledCard(title: "Payload (Plaintext)") {
                        VStack(alignment: .leading, spacing: 10) {
                            Text(text)
                                .font(.system(.caption, design: .monospaced))
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 4)
                        }
                    }
                }

                TitledCard(title: "Hex Dump") {
                    VStack(alignment: .leading, spacing: 10) {
                        if packet.protocolName == "HTTPS" {
                            VStack(alignment: .leading, spacing: 4) {
                                if packet.isDecryptedRequest {
                                    Label("Decrypted by TLS Inspection - hex shows plaintext.", systemImage: "lock.open.fill")
                                        .font(.body.weight(.semibold))
                                        .foregroundColor(AppColors.secureText)
                                } else {
                                    Label("TLS payload is encrypted - hex shows ciphertext.", systemImage: "lock.fill")
                                        .font(.body.weight(.semibold))
                                        .foregroundColor(.secondary)
                                    Text("Enable TLS Inspection in Settings to decrypt HTTPS.")
                                        .font(.body)
                                        .foregroundColor(.secondary)
                                }
                            }
                            .padding(8)
                            .background(Color(.tertiarySystemGroupedBackground))
                            .clipShape(RoundedRectangle(cornerRadius: Box.corner))
                            .padding(.bottom, 2)
                        }
                        ScrollView(.horizontal, showsIndicators: true) {
                            Text(HexDump.format(stored: packet.hexDump))
                                .font(.system(.caption, design: .monospaced))
                                .padding(.vertical, 4)
                        }
                    }
                }
            }
            .padding(.horizontal).padding(.top, 8)
        }
        .detailScreen(packet.isDecryptedRequest ? "Decrypted \(packet.frameLabel)" : "Frame \(packet.frameNumber)")
        .toolbar {
            // Looked up each time, because the list can change while the page is open.
            if let position = list.firstIndex(where: { $0.id == packet.id }) {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button("Previous packet", systemImage: "chevron.up") { show(position - 1) }.disabled(position == 0)
                    Button("Next packet", systemImage: "chevron.down") { show(position + 1) }.disabled(position + 1 >= list.count)
                }
            }
        }
    }

    private func show(_ index: Int) {
        guard list.indices.contains(index) else { return }
        packet = list[index]
    }

    /// Says so when only the port number, and nothing in the packet, makes it HTTP or HTTPS.
    private func protocolText(_ groups: [PacketFields.Group]) -> String {
        let content = groups.first { $0.title == "Content" }?.fields.first?.value
        let isTLS = content?.hasPrefix("TLS ") == true
        let isGuess = switch packet.protocolName {
        case "HTTPS": !isTLS && !packet.isDecryptedRequest
        case "HTTP": content == nil || isTLS
        default: false
        }
        return isGuess ? "\(packet.protocolName), by port number" : packet.protocolName
    }

    private func row(_ label: String, _ value: String) -> some View {
        DetailRow(label: label, value: value)
    }
}
