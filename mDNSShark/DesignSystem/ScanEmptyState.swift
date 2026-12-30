// mDNSShark/DesignSystem/ScanEmptyState.swift
import SwiftUI

/// The empty screen before a scan has results. The Scan button is in the bar above it.
struct ScanEmptyState: View {
    static let scanForDevices = "Tap Scan to find the devices on your network."

    @EnvironmentObject private var scanVM: NetworkScanViewModel
    let symbol: String
    let title: String
    let text: String
    /// The height of the list around it: centres it there, for a screen that shows nothing else.
    var listHeight: CGFloat = 0

    var body: some View {
        ContentUnavailableView {
            Label(scanVM.isScanning ? "Scanning…" : title, systemImage: symbol)
        } description: {
            if !scanVM.isScanning { Text(text) }
        }
        // Less the controls above it. A minimum, so large text can still take more.
        .frame(minHeight: max(listHeight - 120, 0))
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
