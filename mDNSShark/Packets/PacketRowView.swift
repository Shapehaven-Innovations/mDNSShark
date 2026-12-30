// mDNSShark/Packets/PacketRowView.swift
import SwiftUI

struct PacketRowView: View {
    let packet: PacketModel

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            FlowLayout(spacing: 6) {
                // Verbatim avoids locale grouping ("#17,202").
                Text(verbatim: packet.frameLabel).font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
                AppBadge(text: packet.protocolName, color: AppColors.PacketProtocol.color(for: packet.protocolName))
                if packet.isDecryptedRequest {
                    tag("decrypted", AppColors.secureText)
                } else if packet.isReconstructed || packet.hasRelayHeaders {
                    tag("reconstructed", AppColors.warningText)
                }
            }
            Text(verbatim: "\(packet.sourceIP) → \(packet.destinationIP)").font(.subheadline.weight(.semibold))
            Text(verbatim: "\(packet.formattedTimestamp) · \(packet.length) bytes")
                .font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
            if !packet.info.isEmpty {
                Text(verbatim: packet.info).font(.footnote).foregroundStyle(.secondary).lineLimit(2)
            }
        }
        .multilineTextAlignment(.leading)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 16).padding(.vertical, 10)
        .contentShape(Rectangle())
    }

    private func tag(_ text: String, _ color: Color) -> some View {
        Text(text).font(.caption2.weight(.semibold)).foregroundStyle(color)
            .padding(.horizontal, 6).padding(.vertical, 4)
            .background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: 4))
    }
}
