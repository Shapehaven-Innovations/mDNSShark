// mDNSShark/Packets/PacketDetailView.swift
import SwiftUI

struct PacketDetailView: View {
    let packet: PacketModel

    static let proxiedNote = "The payload is what the server sent. Headers, sequence numbers, window size and timing are the relay's (stream-proxied, not wire-captured)."
    /// The packet itself does not record whether its connection was inspected.
    static let inspectedNote = "Stream-proxied, not wire-captured. If TLS Inspection was on, mDNSShark answered this handshake and encrypted these bytes itself, so they are not the server's; the decrypted request shows what the server sent. Without it, the payload is the server's."

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                CardView {
                    VStack(alignment: .leading, spacing: 10) {
                        AdaptiveRow {
                            Text("Packet Summary").font(.headline)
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
                        row("Source",      packet.sourceIP + (packet.sourcePort.map { ":\($0)" } ?? ""))
                        row("Destination", packet.destinationIP + (packet.destinationPort.map { ":\($0)" } ?? ""))
                        row("Protocol",    packet.protocolName)
                        row("Length",      "\(packet.length) bytes")
                        if !packet.info.isEmpty { row("Info", packet.info) }
                        if (packet.isReconstructed || packet.hasRelayHeaders) && !packet.isDecryptedRequest {
                            VStack(alignment: .leading, spacing: 4) {
                                if packet.captureSource == .mdnsListener {
                                    Label("Headers Reconstructed", systemImage: "info.circle")
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text("Received by the mDNS listener in the capture extension. " + MDNSListenerMeta.disclaimerSentence)
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                } else if packet.isLocalDNSAnswer {
                                    Label("Answered on This Phone", systemImage: "info.circle")
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text("This is a reverse lookup of a private address. mDNSShark answered it, so the DNS server above never received the question.")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                } else if packet.hasRelayHeaders {
                                    Label("Headers Reconstructed", systemImage: "info.circle")
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text("The payload is what the server sent. mDNSShark wrote the IP and UDP headers, so TTL and identification are not from the wire.")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                } else {
                                    Label("Reconstructed Inbound", systemImage: "info.circle")
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text(packet.sourcePort == 443 ? Self.inspectedNote : Self.proxiedNote)
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                }
                            }
                            .padding(10)
                            .background(Color.orange.opacity(0.08))
                            .cornerRadius(8)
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
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(AppColors.secureText)
                                } else {
                                    Label("TLS payload is encrypted - hex shows ciphertext.", systemImage: "lock.fill")
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(.secondary)
                                    Text("Enable TLS Inspection in Settings to decrypt HTTPS.")
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                }
                            }
                            .padding(8)
                            .background(Color(.tertiarySystemGroupedBackground))
                            .cornerRadius(8)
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
    }

    private func row(_ label: String, _ value: String) -> some View {
        DetailRow(label: label, value: value)
    }
}
