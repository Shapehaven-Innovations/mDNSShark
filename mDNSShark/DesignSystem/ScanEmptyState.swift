// mDNSShark/DesignSystem/ScanEmptyState.swift
import SwiftUI

/// The empty screen before a scan has results. The Scan button is in the bar above it.
struct ScanEmptyState: View {
    static let scanForDevices = "Tap Scan to find the devices on your network."

    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    let symbol: String
    let title: String
    let text: String
    /// Centres it in the space under the top controls, for a screen that shows nothing else.
    var fillsScreen = false

    var body: some View {
        // At accessibility sizes the text may need more than the screen, so it keeps its own height.
        if fillsScreen, !dynamicTypeSize.isAccessibilitySize {
            content.containerRelativeFrame(.vertical) { height, _ in max(height - 120, 280) }
        } else {
            content
        }
    }

    private var content: some View {
        ContentUnavailableView {
            Label(scanVM.isScanning ? "Scanning…" : title, systemImage: symbol)
        } description: {
            if !scanVM.isScanning { Text(text) }
        }
    }
}

extension View {
    /// A grouped List row with no surface of its own, lined up with the groups.
    func clearListRow() -> some View {
        listRowSeparator(.hidden)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
    }
}
