// mDNSShark/Packets/PacketDetailView.swift
import SwiftUI

struct PacketDetailView: View {
    let packet: PacketModel

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                CardView {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Packet Summary").font(.headline)
                            Spacer()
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
                        if packet.isReconstructed && !packet.isDecryptedRequest {
                            VStack(alignment: .leading, spacing: 4) {
                                if packet.captureSource == .mdnsListener {
                                    Label("Headers Reconstructed", systemImage: "info.circle")
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text("Received by the mDNS listener in the capture extension. " + MDNSListenerMeta.disclaimerSentence)
                                        .font(.caption)
                                        .foregroundColor(.secondary)
                                } else {
                                    Label("Reconstructed Inbound", systemImage: "info.circle")
                                        .font(.caption.weight(.semibold))
                                        .foregroundColor(AppColors.warningText)
                                    Text("Inbound TCP payload is accurate. Sequence numbers and window size are approximate (stream-proxied, not wire-captured).")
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
                    CardView {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Payload (Plaintext)").font(.headline)
                            Divider()
                            Text(text)
                                .font(.system(.caption, design: .monospaced))
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 4)
                        }
                    }
                }

                CardView {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("Hex Dump").font(.headline)
                        Divider()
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
                            .background(Color(.secondarySystemBackground))
                            .cornerRadius(8)
                            .padding(.bottom, 2)
                        }
                        ScrollView(.horizontal, showsIndicators: true) {
                            Text(formattedHexDump(packet.hexDump))
                                .font(.system(.caption, design: .monospaced))
                                .padding(.vertical, 4)
                        }
                    }
                }
            }
            .padding(.horizontal).padding(.top, 8)
        }
        .navigationTitle(packet.isDecryptedRequest ? "Decrypted \(packet.frameLabel)" : "Frame \(packet.frameNumber)")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func formattedHexDump(_ raw: String) -> String {
        // A capped dump ends with a line that counts the bytes left out; it is shown as is.
        let parts = raw.split(separator: "\n", maxSplits: 1)
        let tokens = (parts.first ?? "").split(separator: " ").map { String($0) }
        guard !tokens.isEmpty else { return raw }
        var lines: [String] = []
        var i = 0
        while i < tokens.count {
            // 8 bytes per row so offset, hex and ASCII fit a phone-width card without scrolling.
            let chunk = Array(tokens[i..<min(i + 8, tokens.count)])
            let offset = String(format: "%04x", i)
            let hex = chunk.joined(separator: " ")
            let padded = hex.padding(toLength: 8 * 3 - 1, withPad: " ", startingAt: 0)
            let ascii = chunk
                .compactMap { UInt8($0, radix: 16) }
                .map { ($0 >= 32 && $0 < 127) ? String(UnicodeScalar($0)) : "." }
                .joined()
            lines.append("\(offset)  \(padded)  \(ascii)")
            i += 8
        }
        if parts.count > 1 { lines.append(String(parts[1])) }
        return lines.joined(separator: "\n")
    }

    private func row(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label).foregroundColor(.secondary).font(.subheadline)
            Spacer()
            Text(value).font(.subheadline.weight(.medium)).multilineTextAlignment(.trailing)
        }
    }
}
