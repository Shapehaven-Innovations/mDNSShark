// mDNSShark/Security/OSAdvisoryCard.swift
import SwiftUI

/// One tappable row at the top of Security while this device's iOS is missing the CVE-2026-114015 fix.
struct OSAdvisoryCard: View {
    let advisory: OSAdvisoryRule.Advisory
    @ScaledMetric(relativeTo: .body) private var iconSize: CGFloat = 18
    @State private var showDetails = false

    var body: some View {
        Button { showDetails = true } label: {
            CardView(padding: 0) {
                HStack(spacing: 12) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: min(iconSize, 34)))
                        .foregroundStyle(AppColors.warning)
                        .frame(minWidth: 28)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(advisory.title).font(.body).foregroundStyle(.primary)
                        Text(advisory.subtitle).font(.footnote).foregroundStyle(.secondary)
                    }
                    .multilineTextAlignment(.leading)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Image(systemName: "chevron.right")
                        .font(.footnote.weight(.semibold))
                        .foregroundStyle(.tertiary)
                        .accessibilityHidden(true)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .contentShape(Rectangle())
            }
        }
        .buttonStyle(.plain)
        .sheet(isPresented: $showDetails) { OSAdvisoryDetailsView(advisory: advisory) }
    }
}

/// The full explanation, with the CVE number, every fixed version and Apple's own page.
private struct OSAdvisoryDetailsView: View {
    let advisory: OSAdvisoryRule.Advisory
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                Section { Text(advisory.details).textSelection(.enabled) }
                if let path = advisory.path {
                    Section("How to update") { Text(path) }
                }
                Section {
                    Link(destination: OSAdvisoryRule.referenceURL) {
                        Label("Apple security releases", systemImage: "arrow.up.right.square")
                    }
                }
            }
            .navigationTitle(advisory.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
        }
        .presentationDetents([.medium, .large])
    }
}
