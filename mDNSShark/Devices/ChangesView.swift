// mDNSShark/Devices/ChangesView.swift
import SwiftUI

/// The value "See all" pushes.
struct ChangesLink: Hashable {}

/// The wording of change history that depends on what a scan could tell.
enum ChangeHistoryText {
    static let addressOnly = "Devices known only by address are not tracked."
    static let noAnchor = "This network has no router ID or Wi-Fi name, so devices that did not answer are not listed, "
        + "and networks with the same address range cannot be told apart."

    static func footer(for entry: LANScanEntry?) -> String {
        guard let entry, !entry.hasAnchor else { return addressOnly }
        return addressOnly + " " + noAnchor
    }

    /// "192.168.1.0/24 · Example Wi-Fi", each value as recorded.
    static func network(_ entry: LANScanEntry) -> String {
        [entry.network.subnet, entry.wifi?.ssid].compactMap { $0 }.joined(separator: " · ")
    }
}

/// Every recorded scan that found a change, newest first.
struct ChangesView: View {
    @EnvironmentObject private var lanInventory: LANInventory

    var body: some View {
        let entries = lanInventory.historyEntries.reversed().filter { !$0.events.isEmpty }
        let newest = lanInventory.latestEntry ?? lanInventory.historyEntries.last
        List {
            if let notice = lanInventory.historyNotice {
                Section { Label(notice, systemImage: "exclamationmark.triangle") }
            }
            if !lanInventory.historyLoaded {
                ProgressView("Loading change history").frame(maxWidth: .infinity, minHeight: 88).clearListRow()
            } else if entries.isEmpty, lanInventory.historyNotice == nil {
                Section {
                    ContentUnavailableView {
                        Label("No changes recorded yet", systemImage: "clock.arrow.circlepath")
                    } description: {
                        Text("Changes appear after two scans on the same network.")
                    }
                    .clearListRow()
                } footer: {
                    if let newest, !newest.hasAnchor { Text(ChangeHistoryText.noAnchor) }
                }
            }
            ForEach(entries, id: \.startedAt) { entry in
                Section {
                    ForEach(entry.events) { LANChangeLink(event: $0, showsHashes: true) }
                } header: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(entry.startedAt.formatted(date: .abbreviated, time: .shortened)).font(.subheadline.weight(.semibold))
                        Text(verbatim: ChangeHistoryText.network(entry)).font(.footnote)
                        if let mac = entry.network.gatewayMAC {
                            AdaptiveRow(spacing: 4) {
                                Text("Router")
                                Text(verbatim: mac).wholeValue()
                            }
                            .font(.footnote)
                        }
                    }
                    // Section headers are capitalised by default, which would change the network's own values.
                    .textCase(nil)
                    .accessibilityElement(children: .combine)
                    .accessibilityAddTraits(.isHeader)
                } footer: {
                    if entry.startedAt == entries.first?.startedAt { Text(ChangeHistoryText.footer(for: newest)) }
                }
            }
        }
        .listStyle(.insetGrouped)
        .detailScreen("Change history")
    }
}
