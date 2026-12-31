// mDNSShark/Devices/ChangesView.swift
import SwiftUI

/// The value "See all" pushes.
struct ChangesLink: Hashable {}

/// The wording of change history that depends on what a scan could tell.
enum ChangeHistoryText {
    static let addressOnly = "Devices known only by address are not tracked."
    static let noAnchor = "This network has no router ID or Wi-Fi name, so devices that did not answer are not listed, "
        + "and networks with the same address range cannot be told apart."

    static func notes(for entry: LANScanEntry?) -> [String] {
        guard let entry, !entry.hasAnchor else { return [addressOnly] }
        return [addressOnly, noAnchor]
    }

    static func footer(for entry: LANScanEntry?) -> String { notes(for: entry).joined(separator: " ") }

    /// "192.168.1.0/24 · Example Wi-Fi", each value as recorded.
    static func network(_ entry: LANScanEntry) -> String {
        [entry.network.subnet, entry.wifi?.ssid].compactMap { $0 }.joined(separator: " · ")
    }
}

/// Which recorded scans may be shown. The latest one is free; the earlier ones are only hidden, never deleted.
struct ChangeHistoryAccess: Equatable {
    /// Scans with changes, newest first.
    let shown: [LANScanEntry]
    let lockedCount: Int

    /// `entries` is oldest first, as stored.
    init(entries: [LANScanEntry], hasToolkit: Bool) {
        let changed = entries.reversed().filter { !$0.events.isEmpty }
        shown = hasToolkit ? changed : changed.filter { $0.startedAt == entries.last?.startedAt }
        lockedCount = changed.count - shown.count
    }
}

/// Every recorded scan that found a change, newest first.
struct ChangesView: View {
    @EnvironmentObject private var lanInventory: LANInventory
    @ObservedObject private var purchase = PurchaseManager.shared
    @State private var showPaywall = false
    @State private var selected: ChangeLogLine?
    /// Opens once the sheet is closed, because a page cannot be pushed under it.
    @State private var opening: ChangedDeviceLink?
    @State private var opened: ChangedDeviceLink?

    var body: some View {
        let access = ChangeHistoryAccess(entries: lanInventory.historyEntries, hasToolkit: purchase.hasToolkit)
        let entries = access.shown
        let newest = lanInventory.latestEntry ?? lanInventory.historyEntries.last
        List {
            if let notice = lanInventory.historyNotice {
                BoxSection { Label(notice, systemImage: "exclamationmark.triangle") }
            }
            if !lanInventory.historyLoaded {
                ProgressView("Loading change history").frame(maxWidth: .infinity, minHeight: 88).bareRow()
            } else if entries.isEmpty, access.lockedCount > 0 {
                BoxSection { Text("The latest scan found no changes.") }
            } else if entries.isEmpty, lanInventory.historyNotice == nil {
                ContentUnavailableView {
                    Label("No changes recorded yet", systemImage: "clock.arrow.circlepath")
                } description: {
                    Text("Changes appear after two scans on the same network.")
                }
                .bareRow()
                if let newest, !newest.hasAnchor { Text(ChangeHistoryText.noAnchor).boxFooter() }
            }
            ForEach(ChangeLogDay.days(entries)) { day in
                BoxSection {
                    ForEach(day.lines) { line in
                        Button { selected = line } label: { ChangeLogRow(line: line) }.buttonStyle(.plain)
                    }
                } header: {
                    VStack(alignment: .leading, spacing: 2) {
                        InfoTitle(day.title, points: day.id == entries.first?.startedAt ? ChangeHistoryText.notes(for: entries.first) : [])
                        Text(verbatim: day.network).fontWeight(.regular).foregroundStyle(.secondary)
                        if let mac = day.routerMAC {
                            AdaptiveRow(spacing: 4) {
                                Text("Router")
                                Text(verbatim: mac).wholeValue()
                            }
                            .fontWeight(.regular).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            if access.lockedCount > 0 { lockedRow(access.lockedCount) }
        }
        .onLinkArrival {
            showPaywall = false
            selected = nil
            opening = nil
            opened = nil
        }
        .sheet(item: $selected, onDismiss: {
            opened = opening
            opening = nil
        }, content: { line in
            ChangeSheet(line: line) { link in
                opening = link
                selected = nil
            }
        })
        .navigationDestination(item: $opened) { ChangedDeviceView(link: $0).environment(\.closedByPath, true) }
        .sheet(isPresented: $showPaywall) { PaywallView(purchase: purchase, context: .toolkit) }
        .boxList()
        .detailScreen("Change history")
    }

    private func lockedRow(_ count: Int) -> some View {
        BoxSection {
            Button { showPaywall = true } label: {
                AdaptiveRow(spacing: 12) {
                    Image(systemName: "lock.fill").foregroundStyle(.secondary).accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Earlier scans are part of \(PlanName.toolkit)").foregroundStyle(.primary)
                        Text(count == 1 ? "1 earlier scan with changes" : "\(count) earlier scans with changes").font(.body).foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Text("See plans").foregroundStyle(AppColors.infoText)
                }
                .frame(minHeight: 44)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
        } footer: {
            Text("They stay on this device either way.")
        }
    }
}
