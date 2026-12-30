// mDNSShark/Packets/CaptureWarningSheet.swift
import SwiftUI

struct CaptureWarningSheet: View {
    let onConfirm: () -> Void
    @Binding var isPresented: Bool

    var body: some View {
        NavigationStack {
            // Scrolls so the full notice stays readable in the medium detent.
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    VStack(alignment: .leading, spacing: 12) {
                        Label("iOS may ask to add a VPN configuration. It runs on this device.", systemImage: "lock.shield")
                        Label("Traffic is saved only on this device.", systemImage: "iphone")
                        Label("The packets of the last capture are replaced.", systemImage: "arrow.triangle.2.circlepath")
                    }
                    .font(.body)
                    VStack(alignment: .leading, spacing: 12) {
                        Label("Network Activity", systemImage: "exclamationmark.triangle.fill")
                            .font(.headline)
                            .foregroundColor(AppColors.warningText)

                        Text("This starts a local capture tunnel on your device, and iOS will ask you to allow a VPN configuration. While capturing, mDNSShark can see the network traffic you send: DNS lookups, destination addresses and ports, and website hostnames. If TLS Inspection is on, it can also see decrypted HTTPS content. Passwords you type can be in the capture on pages without HTTPS, and on HTTPS pages when TLS Inspection is on. Decrypted requests and responses are saved on this device until you delete the capture or they expire after 7 days. Starting a capture replaces the packets of the last one, so export it first if you need it. Turning TLS Inspection on does not decrypt traffic captured earlier.\n\nThis data is shown only in this app and saved only on this device, so you can inspect and export your own traffic. Captured traffic is never sent to us or any third party, and is not used for advertising, tracking, or analytics. Your TCP and UDP traffic is forwarded to its destination; ping (ICMP) is not forwarded, and when TLS Inspection is on, QUIC (UDP 443) is blocked so apps fall back to HTTPS. DNS lookups are sent to the resolver set in Settings, which defaults to Google Public DNS (8.8.8.8), so that provider can see them.\n\nYou may notice slower speeds or brief interruptions until you stop capture.")
                            .font(.body)
                            .foregroundColor(.primary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding()
                    .background(Color.secondary.opacity(0.1))
                    .cornerRadius(12)
                }
                .padding()
            }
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
