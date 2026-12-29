// mDNSShark/Requests/RequestsHomeSections.swift
import SwiftUI

/// The Requests segment of Devices, as sections for its list.
struct RequestsHomeSections: View {
    @EnvironmentObject private var store: RequestStore
    let open: () -> Void

    var body: some View {
        if let draft = store.draft {
            Section {
                Button(action: open) { RequestRowView(method: draft.method, url: draft.url, detail: "Continue editing") }.buttonStyle(.plain)
            } header: {
                Text("Draft").accessibilityAddTraits(.isHeader)
            }
        } else {
            Section {
                ContentUnavailableView {
                    Label("No requests yet", systemImage: "paperplane")
                } description: {
                    Text("Write a request to a device on your network or to an HTTPS API and read the reply.")
                } actions: {
                    Button("New request", action: open).buttonStyle(.borderedProminent).controlSize(.large)
                }
                .clearListRow()
            }
        }
    }
}

/// Method, address and one line of detail.
struct RequestRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let method: String
    let url: String
    let detail: String

    var body: some View {
        AdaptiveRow(spacing: 12) {
            RequestMethodLabel(method: method)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: Self.short(url).wrappingAsAddress(longerThan: dynamicTypeSize.isAccessibilitySize ? 8 : 24))
                    .font(.system(.subheadline, design: .monospaced).weight(.semibold)).foregroundStyle(Color.primary)
                    .lineLimit(dynamicTypeSize.isAccessibilitySize ? 4 : 2)
                Text(detail).font(.footnote).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if !dynamicTypeSize.isAccessibilitySize {
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(.tertiary)
            }
        }
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: "\(method) \(url), \(detail)"))
        .accessibilityAddTraits(.isButton)
    }

    /// Without "https://", which nearly every row would start with; "http://" stays because it is the exception.
    static func short(_ url: String) -> String {
        url.lowercased().hasPrefix("https://") && url.count > 8 ? String(url.dropFirst(8)) : url
    }
}

struct RequestMethodLabel: View {
    let method: String

    var body: some View {
        Text(verbatim: method).font(.system(.subheadline, design: .monospaced).weight(.bold))
            .foregroundStyle(SendConfirmation.safeMethods.contains(method.uppercased()) ? AppColors.infoText : AppColors.warningText)
    }
}
