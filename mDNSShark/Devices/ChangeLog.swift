// mDNSShark/Devices/ChangeLog.swift
import SwiftUI

/// One change with the time of its scan.
struct ChangeLogLine: Identifiable, Equatable {
    let time: Date
    let event: LANChangeEvent
    var id: UUID { event.id }

    var clock: String { String(SiteRowModel.time(time).prefix(5)) }

    var tag: String {
        switch event.kind {
        case .firstSeen: "NEW"
        case .returned: "BACK"
        case .notSeen: "GONE"
        case .portsChanged: "PORT"
        case .certificateChanged: "CERT"
        }
    }

    /// Tells a certificate with another name or issuer apart from a plain renewal.
    var warning: String? { event.identityChanged == true ? "New name or issuer" : nil }

    /// The row's second line. Hashes are cut to six digits so it fits; the sheet has them in full.
    var detail: String {
        guard event.kind == .certificateChanged else { return LANChangeRowModel(event: event, now: time).detail }
        let hashes = [event.previousSHA256, event.currentSHA256].compactMap { $0.map { String($0.prefix(6)) } }
        return [event.port.map(String.init), hashes.isEmpty ? nil : hashes.joined(separator: " → ")].compactMap { $0 }.joined(separator: " · ")
    }
}

/// The changes of one day on one network, newest first.
struct ChangeLogDay: Identifiable, Equatable {
    /// The time of its newest scan.
    let id: Date
    let network: String
    /// Missing when none of its scans knew the router.
    var routerMAC: String?
    var lines: [ChangeLogLine]

    var title: String { id.formatted(date: .abbreviated, time: .omitted) }

    /// `entries` is newest first. Another network in between starts a new group, so the log stays in order.
    static func days(_ entries: [LANScanEntry], calendar: Calendar = .current) -> [ChangeLogDay] {
        var days: [ChangeLogDay] = []
        for entry in entries where !entry.events.isEmpty {
            let network = ChangeHistoryText.network(entry), mac = entry.network.knownGatewayMAC == nil ? nil : entry.network.gatewayMAC
            let lines = entry.events.map { ChangeLogLine(time: entry.startedAt, event: $0) }
            if let last = days.last, last.network == network, mac == nil || last.routerMAC == nil || last.routerMAC == mac, calendar.isDate(last.id, inSameDayAs: entry.startedAt) {
                days[days.count - 1].lines += lines
                days[days.count - 1].routerMAC = last.routerMAC ?? mac
            } else {
                days.append(ChangeLogDay(id: entry.startedAt, network: network, routerMAC: mac, lines: lines))
            }
        }
        return days
    }
}

struct ChangeLogHeader: MarksOwnHeading {
    let day: ChangeLogDay
    let points: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            InfoTitle(day.title, points: points)
            Group {
                Text(verbatim: day.network)
                if let mac = day.routerMAC {
                    AdaptiveRow(spacing: 4) {
                        Text("Router")
                        Text(verbatim: mac).wholeValue()
                    }
                }
            }
            .fontWeight(.regular).foregroundStyle(.secondary)
        }
    }
}

struct ChangeLogRow: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let line: ChangeLogLine

    var body: some View {
        let isLarge = dynamicTypeSize.isAccessibilitySize
        let layout = isLarge ? AnyLayout(VStackLayout(alignment: .leading, spacing: 4)) : AnyLayout(HStackLayout(alignment: .firstTextBaseline, spacing: 10))
        layout {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Text(verbatim: line.clock)
                Text(verbatim: line.tag).fontWeight(.semibold)
            }
            .foregroundStyle(.secondary).fixedSize()
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: line.event.name.wrappingAsAddress(longerThan: isLarge ? 8 : 16))
                if !line.detail.isEmpty { Text(verbatim: line.detail).foregroundStyle(.secondary) }
                if let warning = line.warning { Text(verbatim: warning).foregroundStyle(AppColors.warningText) }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.body.monospaced())
        .contentShape(Rectangle())
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(verbatim: [line.clock, LANChangeRowModel.title(line.event.kind), line.event.name, line.detail, line.warning ?? ""].filter { !$0.isEmpty }.joined(separator: ", ")))
        .accessibilityAddTraits(.isButton)
    }
}

/// Everything recorded about one change, and the way to its device.
struct ChangeSheet: View {
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    @EnvironmentObject private var lanInventory: LANInventory
    let line: ChangeLogLine
    let open: (ChangedDeviceLink) -> Void

    var body: some View {
        let event = line.event
        let live = scanVM.devices.first { lanInventory.bindings[$0.id] == .record(event.recordID) }?.id
        NoteSheet(title: LANChangeRowModel.title(event.kind)) {
            DetailRow(label: "Time", value: "\(line.time.formatted(date: .abbreviated, time: .omitted)), \(SiteRowModel.time(line.time))")
            row("Device", event.name)
            if let ip = event.ip, ip != event.name { row("Address", ip) }
            if let seen = event.lastSeen { row("Last seen", "\(seen.formatted(date: .abbreviated, time: .omitted)), \(SiteRowModel.time(seen))") }
            if let port = event.port { row("Port", String(port)) }
            if let opened = event.opened, !opened.isEmpty { row("Opened", opened.map(String.init).joined(separator: ", ")) }
            if let closed = event.closed, !closed.isEmpty { row("Closed", closed.map(String.init).joined(separator: ", ")) }
            if let warning = line.warning {
                Divider()
                Text(verbatim: warning).foregroundStyle(AppColors.warningText)
            }
            if let hash = event.previousSHA256 { hashRow("Was", hash) }
            if let hash = event.currentSHA256 { hashRow("Now", hash) }
            if live != nil || lanInventory.records.contains(where: { $0.id == event.recordID }) {
                Divider()
                Button { open(ChangedDeviceLink(recordID: event.recordID, liveRowID: live)) } label: {
                    Text("Open device").frame(maxWidth: .infinity, minHeight: 32, alignment: .leading).contentShape(Rectangle())
                }
                .foregroundStyle(AppColors.infoText)
            }
        }
    }

    @ViewBuilder private func row(_ label: String, _ value: String) -> some View {
        Divider()
        DetailRow(label: label, value: value, literal: true)
    }

    @ViewBuilder private func hashRow(_ label: String, _ hash: String) -> some View {
        Divider()
        VStack(alignment: .leading, spacing: 2) {
            Text(verbatim: "\(label) (SHA-256)").foregroundStyle(.secondary)
            Text(verbatim: hash.wrappingWithoutHyphens(longerThan: 8)).monospaced().accessibilityLabel(Text(verbatim: hash))
        }
        .contextMenu { Button("Copy", systemImage: "doc.on.doc") { UIPasteboard.general.string = hash } }
    }
}
