// mDNSShark/Security/OSAdvisoryRow.swift
import SwiftUI

/// One tappable row at the top of Security while this device's iOS is missing the CVE-2026-114015 fix.
struct OSAdvisoryRow: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let advisory: OSAdvisoryRule.Advisory
    let onOpen: () -> Void

    var body: some View {
        Button(action: onOpen) {
            HStack(spacing: 12) {
                AdaptiveRow(spacing: 12) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(AppColors.warning)
                        .frame(minWidth: 28)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(advisory.title).font(.body).foregroundStyle(.primary)
                        Group {
                            if dynamicTypeSize.isAccessibilitySize {
                                // On its own line, so the CVE number is never split.
                                Text(OSAdvisoryRule.cveID).wholeValue()
                                Text(advisory.action)
                            } else {
                                Text(advisory.subtitle)
                            }
                        }
                        .font(.body).foregroundStyle(.secondary)
                    }
                }
                .multilineTextAlignment(.leading)
                .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "chevron.right")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
            }
            .frame(minHeight: 44)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

/// The full explanation, with the CVE number, every fixed version and Apple's own page.
struct OSAdvisoryDetailsView: View {
    let advisory: OSAdvisoryRule.Advisory
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                BoxSection { Text(advisory.details).textSelection(.enabled) }
                if let path = advisory.path {
                    BoxSection("How to update") { Text(path) }
                }
                BoxSection {
                    Link(destination: OSAdvisoryRule.referenceURL) {
                        Label("Apple security releases", systemImage: "arrow.up.right.square")
                    }
                    .boxAction()
                }
            }
            .boxList()
            .navigationTitle(advisory.title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } }
            }
        }
        .presentationDetents([.medium, .large])
    }
}
