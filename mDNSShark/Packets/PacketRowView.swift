// mDNSShark/Packets/PacketRowView.swift
import SwiftUI

/// Three lines: the other end with the protocol at the right, the addresses, then number, time and size.
/// One line each, so all rows are equally high; at accessibility sizes the lines wrap and the badge moves under them.
struct PacketRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let packet: PacketModel
    /// The remote end: the scanned device at that address, else the name a DNS reply or a TLS handshake gave.
    var name: String?

    var body: some View {
        let stacked = dynamicTypeSize.isAccessibilitySize
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 8) {
                Text(verbatim: packet.rowTitle(name: name)).font(.body.weight(.semibold)).foregroundStyle(Color.primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                if !stacked { pill }
            }
            Text(verbatim: "\(packet.sourceIP) → \(packet.destinationIP)")
            Text(verbatim: packet.rowFacts).monospacedDigit()
            if stacked { pill }
        }
        .font(.body).foregroundStyle(.secondary)
        .lineLimit(stacked ? nil : 1)
        .multilineTextAlignment(.leading)
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, Box.inset).padding(.vertical, Box.rowPadding)
        .contentShape(Rectangle())
    }

    private var pill: some View {
        AppBadge(text: packet.protocolName, color: AppColors.PacketProtocol.color(for: packet.protocolName),
                 sizedFor: PacketCaptureChip.knownProtocols.sorted())
    }
}

extension PacketModel {
    /// "to Living room TV", or the address of the other end when it has no name.
    func rowTitle(name: String?) -> String { (direction == .outbound ? "to " : "from ") + (name ?? remoteIP) }

    /// "#3279 · 16:05:12 · 74 bytes", then Decrypted or Reconstructed last, so a full line cuts nothing else.
    var rowFacts: String {
        // Without the milliseconds; the packet page has them.
        let facts = [frameLabel, String(formattedTimestamp.prefix(8)), "\(length) \(length == 1 ? "byte" : "bytes")"]
        let mark = isDecryptedRequest ? ["Decrypted"] : isReconstructed || hasRelayHeaders ? ["Reconstructed"] : []
        return (facts + mark).joined(separator: " · ")
    }
}
