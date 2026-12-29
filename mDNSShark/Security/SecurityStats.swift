// mDNSShark/Security/SecurityStats.swift
import SwiftUI

/// The two numbers at the top of Security.
struct SecurityStats: Equatable {
    struct Tile: Equatable, Identifiable {
        let value: Int
        let label: String
        let severity: Severity
        var id: String { label }
    }

    let tiles: [Tile]

    /// `findings` are the listed ones, so this device's own iOS warning never adds to the count.
    init(findings: [SecurityFinding], vulnerableDevices: Int) {
        let listed = findings.filter { $0.source != .thisPhone }.count
        tiles = [
            Tile(value: listed, label: listed == 1 ? "Finding" : "Findings", severity: .informational),
            Tile(value: vulnerableDevices, label: vulnerableDevices == 1 ? "Device with warnings" : "Devices with warnings", severity: .warning)
        ]
    }
}

struct SecurityStatsView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let stats: SecurityStats

    var body: some View {
        // Side by side the labels are cut at accessibility sizes, so there the tiles stack.
        let stacked = dynamicTypeSize.isAccessibilitySize
        let layout = stacked ? AnyLayout(VStackLayout(alignment: .leading, spacing: 16)) : AnyLayout(HStackLayout(alignment: .top, spacing: 0))
        layout {
            ForEach(stats.tiles) { tile in
                VStack(alignment: stacked ? .leading : .center, spacing: 2) {
                    Text("\(tile.value)").font(.title.weight(.bold)).foregroundStyle(tile.severity.textColor)
                    Text(tile.label).font(.footnote).foregroundStyle(.secondary)
                }
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: stacked ? .leading : .center)
                .accessibilityElement(children: .combine)
            }
        }
        .padding(.vertical, 6)
    }
}
