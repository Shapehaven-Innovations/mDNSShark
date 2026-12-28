// mDNSShark/Settings/CertDetailCard.swift
import SwiftUI
import UIKit
import DeviceFingerprint

struct CertDetailCard: View {
    let cert: SecCertificate

    private var summary: TLSCertificateSummary? { X509Summary.make(cert) }
    private var subject: String { summary?.subjectCN ?? "Unknown" }
    private var expiry: Date? { summary?.notAfter }
    private var fingerprint: String { summary?.sha256 ?? "Unknown" }
    private var isExpiringSoon: Bool {
        guard let d = expiry else { return false }
        return d.timeIntervalSinceNow < 30 * 86400
    }

    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            LabeledContent("Subject") {
                Text(subject).lineLimit(1).truncationMode(.middle)
            }
            if let d = expiry {
                LabeledContent("Expires") {
                    Text(d, style: .date)
                        .foregroundColor(isExpiringSoon ? .red : .primary)
                }
            }
            HStack {
                // Middle truncation keeps both ends of the hash visible without overflowing the card.
                LabeledContent("Fingerprint") {
                    Text(fingerprint).lineLimit(1).truncationMode(.middle)
                }
                Spacer()
                Button(copied ? "Copied" : "Copy") {
                    UIPasteboard.general.string = fingerprint
                    copied = true
                    Task { try? await Task.sleep(nanoseconds: 2_000_000_000); copied = false }
                }
                .font(.caption)
                .buttonStyle(.borderless)
            }
        }
        .font(.subheadline)
    }
}
