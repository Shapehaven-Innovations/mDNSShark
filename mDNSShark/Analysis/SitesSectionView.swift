// mDNSShark/Analysis/SitesSectionView.swift
import SwiftUI

struct SiteLink: Hashable { let key: String }

/// A full list of sites, one tap from the Analysis page.
enum SiteList: Hashable {
    case all, repeating, port80

    var title: String {
        switch self {
        case .all: "Sites contacted"
        case .repeating: "Sites on a timer"
        case .port80: "Internet sites on port 80"
        }
    }

    var emptyText: String {
        switch self {
        case .all: "No sites in this capture."
        case .repeating: "No site connects on a timer."
        case .port80: "No internet site on port 80."
        }
    }

    /// Latest contact first.
    func sites(in snapshot: SiteSnapshot?) -> [SiteEntry] {
        let all = snapshot?.sites ?? []
        let chosen = switch self {
        case .all: all
        case .repeating: SiteInsights.repeating(all).map(\.site)
        case .port80: SiteInsights.onPort80(all)
        }
        return chosen.sorted { ($0.lastSeen, $1.key) > ($1.lastSeen, $0.key) }
    }
}

/// The latest sites of the current capture, and a link to all of them.
struct SitesSectionView: View {
    private static let shown = 5
    @ObservedObject var store: SiteStore
    let isCapturing: Bool

    var body: some View {
        let sites = SiteList.all.sites(in: store.snapshot)
        BoxSection {
            if sites.isEmpty {
                Text(emptyText).font(.body).foregroundStyle(.secondary)
            }
            ForEach(sites.prefix(Self.shown)) { site in
                NavigationLink(value: SiteLink(key: site.key)) { SiteRowView(model: SiteRowModel(entry: site)) }
            }
            if sites.count > Self.shown {
                NavigationLink(value: SiteList.all) { Text(verbatim: "All \(sites.count) sites").font(.body) }
            }
        } header: {
            InfoTitle(sites.isEmpty ? "Sites contacted" : "Sites contacted · \(sites.count)", points: sites.isEmpty ? [] : SiteSnapshot.notes)
        } footer: {
            if let snapshot = store.snapshot, snapshot.sitesTruncated { Text("Only the first \(snapshot.sites.count) sites were recorded.") }
        }
    }

    private var emptyText: String {
        if isCapturing { return "Waiting for connections…" }
        return store.snapshot == nil ? "Start a capture on Packets. Sites appear here while it runs." : "No sites in this capture."
    }
}

struct SiteListView: View {
    @ObservedObject var store: SiteStore
    let list: SiteList

    var body: some View {
        let sites = list.sites(in: store.snapshot)
        List {
            BoxSection {
                if sites.isEmpty { Text(list.emptyText).font(.body).foregroundStyle(.secondary) }
                ForEach(sites) { site in
                    NavigationLink(value: SiteLink(key: site.key)) { SiteRowView(model: SiteRowModel(entry: site)) }
                }
            } footer: {
                if let snapshot = store.snapshot, !sites.isEmpty { Text(snapshot.note) }
            }
        }
        .boxList()
        .navigationTitle(list.title)
        .navigationBarTitleDisplayMode(.inline)
    }
}

private extension SiteSnapshot {
    static let notes = ["From this capture only.", "Some sites can be missed, and iOS does not say which app made a connection."]

    var note: String {
        let note = Self.notes.joined(separator: " ")
        return sitesTruncated ? "Only the first \(sites.count) sites were recorded. " + note : note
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
                    .font(.system(.body, design: .monospaced).weight(.semibold))
                Text(verbatim: model.detailText).font(.body).foregroundStyle(.secondary)
                if let text = model.repeatText { RepeatLabel(text: text) }
                if let text = model.candidatesText {
                    Text(verbatim: text.wrappingAsAddress(longerThan: isLarge ? 8 : 24)).font(.body).foregroundStyle(.secondary)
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
        .font(.body.weight(.medium)).foregroundStyle(AppColors.warningText)
    }
}
