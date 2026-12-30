// mDNSShark/Devices/NetworkLine.swift
import SwiftUI
import WidgetSnapshot

/// The line above the device list: the network, how many devices, and how many are in each status.
struct NetworkLine: Equatable {
    struct StatusCount: Equatable, Identifiable {
        let status: SecurityStatus
        let count: Int
        var id: SecurityStatus { status }
        var text: String { status.term.devices(count) }
    }

    let network: String
    /// Empty while a scan runs, because the counts still move.
    let statuses: [StatusCount]
    /// "Scanning…" while a scan runs.
    let activity: String?

    init(cidr: String, total: Int, counts: [SecurityStatus: Int], isScanning: Bool) {
        let devices = "\(total) \(total == 1 ? "device" : "devices")"
        network = cidr == "Unknown" || cidr.isEmpty ? devices : "\(cidr) · \(devices)"
        activity = isScanning ? "Scanning…" : nil
        statuses = isScanning ? [] : [SecurityStatus.noFindings, .informational, .accepted, .warning, .critical, .pending, .notChecked].compactMap { status in
            guard let count = counts[status], count > 0 else { return nil }
            return StatusCount(status: status, count: count)
        }
    }

    var accessibilityLabel: String {
        ([network] + statuses.map(\.text) + [activity].compactMap { $0 }).joined(separator: ", ")
    }
}

struct NetworkLineView: View {
    let line: NetworkLine

    var body: some View {
        // One row when it fits, else the counts wrap under the network.
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 12) {
                network.fixedSize()
                Spacer(minLength: 0)
                HStack(spacing: 10) { details }.fixedSize()
            }
            VStack(alignment: .leading, spacing: 4) {
                network
                FlowLayout(spacing: 10) { details }
            }
        }
        .font(.body)
        .foregroundStyle(.secondary)
        .frame(maxWidth: .infinity, alignment: .leading)
        // Keeps the last dot clear of the rounded section corner on iOS 26.
        .padding(.horizontal, 12)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(line.accessibilityLabel)
    }

    private var network: some View { Text(verbatim: line.network).monospacedDigit() }

    @ViewBuilder private var details: some View {
        if let activity = line.activity { Text(activity) }
        ForEach(line.statuses) { item in
            HStack(spacing: 4) {
                Circle().fill(item.status.color).frame(width: 8, height: 8)
                Text(item.text)
            }
        }
    }
}
