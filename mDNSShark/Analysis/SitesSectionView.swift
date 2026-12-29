// mDNSShark/Analysis/SitesSectionView.swift
import SwiftUI

struct SiteLink: Hashable { let key: String }

/// The sites the current capture contacted, latest first.
struct SitesSectionView: View {
    @ObservedObject var store: SiteStore
    let isCapturing: Bool

    var body: some View {
        let sites = (store.snapshot?.sites ?? []).sorted { ($0.lastSeen, $1.key) > ($1.lastSeen, $0.key) }
        Section {
            if sites.isEmpty {
                Text(emptyText).font(.subheadline).foregroundStyle(.secondary)
            }
            ForEach(sites) { site in
                NavigationLink(value: SiteLink(key: site.key)) { SiteRowView(model: SiteRowModel(entry: site)) }
            }
        } header: {
            Text(sites.isEmpty ? "Sites contacted" : "Sites contacted · \(sites.count)")
        } footer: {
            if !sites.isEmpty { Text(footer) }
        }
    }

    private var emptyText: String {
        if isCapturing { return "Waiting for connections…" }
        return store.snapshot == nil ? "Start a capture on Packets. Sites appear here while it runs." : "No sites in this capture."
    }

    private var footer: String {
        let note = "From this capture only. Some sites can be missed, and iOS does not say which app made a connection."
        guard let snapshot = store.snapshot, snapshot.sitesTruncated else { return note }
        return "Showing the first \(snapshot.sites.count) sites; later ones were not recorded. " + note
    }
}

struct SiteRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let model: SiteRowModel

    var body: some View {
        let isLarge = dynamicTypeSize.isAccessibilitySize
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            // The symbol takes room the name needs at the largest sizes.
            if !isLarge { Image(systemName: model.symbol).foregroundStyle(Color.accentColor).frame(width: 24) }
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: model.title.wrappingAsAddress(longerThan: isLarge ? 8 : 24))
                    .font(.system(.subheadline, design: .monospaced).weight(.semibold))
                Text(verbatim: model.detailText).font(.footnote).foregroundStyle(.secondary)
                if let text = model.repeatText { RepeatLabel(text: text) }
                if let text = model.candidatesText {
                    Text(verbatim: text.wrappingAsAddress(longerThan: isLarge ? 8 : 24)).font(.footnote).foregroundStyle(.secondary)
                }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: model.accessibilityLabel))
    }
}

struct RepeatLabel: View {
    let text: String

    var body: some View {
        // Not a Label: in a list its icon is indented.
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: "clock.arrow.circlepath").accessibilityHidden(true)
            Text(verbatim: text)
        }
        .font(.footnote.weight(.medium)).foregroundStyle(AppColors.warningText)
    }
}
