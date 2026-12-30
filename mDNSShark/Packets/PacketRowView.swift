// mDNSShark/Packets/PacketRowView.swift
import SwiftUI

struct PacketRowView: View {
    let packet: PacketModel
    /// The remote end: the scanned device at that address, else the name a DNS reply or a TLS handshake gave.
    var name: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            FlowLayout(spacing: 6) {
                // Verbatim avoids locale grouping ("#17,202").
                Text(verbatim: packet.frameLabel).font(.body.monospacedDigit()).foregroundStyle(.secondary)
                AppBadge(text: packet.protocolName, color: AppColors.PacketProtocol.color(for: packet.protocolName))
                if packet.isDecryptedRequest {
                    AppBadge(text: "Decrypted", color: AppColors.Badge.secure)
                } else if packet.isReconstructed || packet.hasRelayHeaders {
                    AppBadge(text: "Reconstructed", color: AppColors.Badge.neutral)
                }
            }
            if let name { Text(verbatim: (packet.direction == .outbound ? "to " : "from ") + name).font(.body.weight(.semibold)) }
            Text(verbatim: "\(packet.sourceIP) → \(packet.destinationIP)").font(name == nil ? .body.weight(.semibold) : .body)
            Text(verbatim: "\(packet.formattedTimestamp) · \(packet.length) bytes")
                .font(.body.monospacedDigit()).foregroundStyle(.secondary)
            if !packet.info.isEmpty {
                Text(verbatim: packet.info).font(.body).foregroundStyle(.secondary).lineLimit(2)
            }
        }
        .multilineTextAlignment(.leading)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 16).padding(.vertical, 10)
        .contentShape(Rectangle())
    }
}
