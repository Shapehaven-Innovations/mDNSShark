// mDNSShark/Security/OSAdvisoryCard.swift
import SwiftUI

/// Compact warning at the top of Security while this device's iOS is missing the CVE-2026-114015 fix.
struct OSAdvisoryCard: View {
    let advisory: OSAdvisoryRule.Advisory
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var showDetails = false

    var body: some View {
        // Side by side at normal sizes, stacked at accessibility sizes so no text is squeezed.
        let stacked = typeSize.isAccessibilitySize
        let top = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 12)) : AnyLayout(HStackLayout(spacing: 12))
        let bottom = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4)) : AnyLayout(HStackLayout(spacing: 12))

        CardView(padding: 0) {
            VStack(alignment: .leading, spacing: 0) {
                top {
                    icon
                    VStack(alignment: .leading, spacing: 2) {
                        Text(advisory.title).font(.headline)
                        Text(advisory.line).font(.subheadline).foregroundStyle(.secondary)
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 14)
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(spokenText)
                .accessibilityAddTraits(.isHeader)

                Divider()

                bottom {
                    if let path = advisory.path {
                        Text(path)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityHidden(true)
                    }
                    if !stacked { Spacer(minLength: 0) }
                    detailsButton
                }
                .padding(.horizontal, 16)
                .padding(.vertical, stacked ? 8 : 0)
                .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            }
        }
        .sheet(isPresented: $showDetails) { OSAdvisoryDetailsView(advisory: advisory) }
    }

    private var icon: some View {
        Image(systemName: "exclamationmark.triangle.fill")
            .font(.system(size: 20))
            .foregroundStyle(.white)
            .frame(width: 40, height: 40)
            .background(AppColors.warning, in: RoundedRectangle(cornerRadius: 10))
    }

    private var detailsButton: some View {
        Button { showDetails = true } label: {
            HStack(spacing: 4) {
                Text("Details").font(.subheadline)
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).accessibilityHidden(true)
            }
            .frame(minHeight: 44)
            .contentShape(Rectangle())
        }
    }

    private var spokenText: String {
        let path = advisory.path.map { " \($0.replacingOccurrences(of: " > ", with: ", "))." } ?? ""
        return "\(advisory.title). \(advisory.line)\(path)"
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
