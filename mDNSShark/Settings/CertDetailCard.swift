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

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @State private var copied = false

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            field("Subject") {
                Text(subject).lineLimit(1).truncationMode(.middle)
            }
            if let d = expiry {
                field("Expires") {
                    Text(d, style: .date)
                        .foregroundColor(isExpiringSoon ? .red : .primary)
                }
            }
            AdaptiveRow {
                // Middle truncation keeps both ends of the hash visible without overflowing the card.
                field("Fingerprint") {
                    Text(fingerprint).lineLimit(1).truncationMode(.middle)
                }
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

    /// The value sits under its label at accessibility sizes.
    private func field(_ label: String, @ViewBuilder value: () -> some View) -> some View {
        AdaptiveRow {
            Text(label).fixedSize()
            value().foregroundStyle(.secondary).frame(maxWidth: .infinity, alignment: dynamicTypeSize.isAccessibilitySize ? .leading : .trailing)
        }
        .accessibilityElement(children: .combine)
    }
}
