// mDNSShark/DesignSystem/ScanEmptyState.swift
import SwiftUI

/// The empty screen before a scan has results: what is missing, and the button that fixes it.
struct ScanEmptyState: View {
    @EnvironmentObject private var coordinator: AppCoordinator
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    let symbol: String
    let title: String
    let text: String

    var body: some View {
        ContentUnavailableView {
            Label(scanVM.isScanning ? "Scanning…" : title, systemImage: symbol)
        } description: {
            if !scanVM.isScanning { Text(text) }
        } actions: {
            if !scanVM.isScanning {
                Button("Scan") { coordinator.startHeaderScan() }.buttonStyle(.borderedProminent).controlSize(.large)
            }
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
