// mDNSShark/Packets/CaptureWarningSheet.swift
import SwiftUI

struct CaptureWarningSheet: View {
    let onConfirm: () -> Void
    @Binding var isPresented: Bool
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private var points: [(icon: String, title: String, detail: String)] {
        let servers = SharedSettings.dnsServers
        let isGoogle = servers.allSatisfy { ["8.8.8.8", "8.8.4.4"].contains($0) }
        return [
            ("lock.shield", "Local VPN (packet tunnel)", "Runs on this iPhone. iOS may ask to add a VPN configuration."),
            ("list.bullet.rectangle", "Captured packets", "DNS, TCP, UDP, ICMP and other IPv4 protocols, plus mDNS over IPv4 and IPv6, with headers and payload. TLS Inspection adds decrypted HTTPS requests and responses."),
            ("key", "Credentials", "Plain HTTP logins are readable. So are HTTPS logins with TLS Inspection on."),
            ("iphone", "Stored on this iPhone", "Kept until you delete the capture or start a new one. Never sent to us or anyone else. Not used for ads, tracking or analytics."),
            ("globe", "DNS resolver: \(servers.joined(separator: ", "))", "\(isGoogle ? "Google Public DNS sees" : servers.count > 1 ? "These servers see" : "This server sees") your lookups. Change it in Settings."),
            ("arrow.triangle.2.circlepath", "Overwrites the last capture", "Export the PCAP first if you need it."),
            ("speedometer", "Throughput and ICMP", "Can be slower while capturing. ICMP echo (ping)\(SharedSettings.includeAllNetworksInCapture ? "" : " to the internet") is not forwarded.")
        ]
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(points.enumerated()), id: \.offset) { index, point in
                        if index > 0 { Divider() }
                        AdaptiveRow(spacing: 12) {
                            Image(systemName: point.icon).font(.title2).foregroundStyle(AppColors.infoText)
                                .frame(width: dynamicTypeSize.isAccessibilitySize ? nil : 36).accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(verbatim: point.title).font(.body.weight(.semibold))
                                Text(verbatim: point.detail).foregroundStyle(.secondary)
                            }
                            .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(.vertical, 10)
                        .accessibilityElement(children: .combine)
                    }
                }
                .font(.body)
                .padding(.horizontal, Box.inset)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Box.color, in: RoundedRectangle(cornerRadius: Box.corner))
                .padding(Box.margin)
            }
            .background(Color(.systemGroupedBackground))
            .safeAreaInset(edge: .bottom, spacing: 0) { buttons }
            .navigationTitle("Before You Start")
            .navigationBarTitleDisplayMode(.inline)
        }
    }

    /// Outside the scrolling text, so Start Capture is always in reach.
    private var buttons: some View {
        VStack(spacing: 12) {
            Button {
                isPresented = false
                onConfirm()
            } label: {
                Text("Start Capture")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding()
                    .background(AppColors.info)
                    .foregroundColor(.white)
                    .cornerRadius(12)
            }

            Button { isPresented = false } label: { Text("Cancel").font(.subheadline).tapTarget() }
                .foregroundColor(.secondary)
        }
        .padding(.horizontal).padding(.vertical, 8)
        .background(.bar)
    }
}
