import SwiftUI

/// The in-memory Bluetooth advertisement log, newest first, with JSON and CSV export.
struct BLEAdvertisementLogView: View {
    @EnvironmentObject var bluetooth: BluetoothViewModel
    @EnvironmentObject private var coordinator: AppCoordinator
    @Environment(\.dismiss) private var dismiss
    @State private var showClearConfirm = false
    @State private var showExportError = false

    private enum Format { case json, csv }

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm:ss.SSS"
        return f
    }()

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                Text(BLEAdvertisementLogExport.label)
                    .font(.body)
                    .foregroundColor(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16).padding(.vertical, 8)
                if bluetooth.logNotKept > 0 {
                    Text(Self.keptText(bluetooth.log.count, notKept: bluetooth.logNotKept))
                        .font(.body)
                        .foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 16).padding(.bottom, 8)
                }
                Divider()
                if bluetooth.log.isEmpty {
                    Spacer()
                    VStack(spacing: 12) {
                        Image(systemName: BluetoothSymbol.name).font(.largeTitle).foregroundColor(.secondary)
                        Text("No advertisements yet. Scan for Bluetooth devices on the Devices tab.")
                            .foregroundColor(.secondary)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 32)
                    }
                    Spacer()
                } else {
                    List {
                        BoxRows(items: bluetooth.log.reversed()) { row($0).frame(maxWidth: .infinity, alignment: .leading) }
                    }
                    .boxList()
                }
            }
            .navigationTitle("Bluetooth")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("Done") { dismiss() }
                }
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Menu {
                        Section {
                            Button("Export JSON") { export(.json) }
                            Button("Export CSV") { export(.csv) }
                        } header: {
                            Text("Includes names, fixed addresses and raw advertisement data of nearby devices.")
                        }
                    } label: {
                        Label("Export", systemImage: "square.and.arrow.up")
                    }
                    .disabled(bluetooth.log.isEmpty)
                    Button(role: .destructive) { showClearConfirm = true } label: {
                        Label("Clear", systemImage: "trash")
                    }
                    .foregroundColor(AppColors.critical)
                    .disabled(bluetooth.log.isEmpty)
                }
            }
            .onAppear { BLEAdvertisementLogExport.purgeStaleExports() }
            .confirmationDialog("Clear Advertisement Log?", isPresented: $showClearConfirm, titleVisibility: .visible) {
                Button("Clear", role: .destructive) { bluetooth.clearLog() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This removes every logged advertisement from memory. Saved devices are kept.")
            }
            .alert("Export Failed", isPresented: $showExportError) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("The export file could not be written.")
            }
        }
    }

    private func row(_ record: BLEAdvertisementRecord) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Text(Self.timeFormatter.string(from: record.at))
                    .font(.body.monospacedDigit())
                    .foregroundColor(.secondary)
                Spacer()
                Text("\(record.rssi) dBm")
                    .font(.body.monospacedDigit())
                    .foregroundColor(.secondary)
            }
            Text(record.name ?? "Unnamed")
                .font(.body.weight(.medium))
            if let company = record.companyName {
                Text("Advertised company: \(company)").font(.body).foregroundColor(.secondary)
            }
            if !record.serviceUUIDs.isEmpty {
                Text(record.serviceUUIDs.joined(separator: ", "))
                    .font(.caption2.monospaced())
                    .foregroundColor(.secondary)
            }
            ForEach(record.lines, id: \.self) { Text(verbatim: $0).font(.body).foregroundColor(.secondary) }
            ForEach(record.dataLines, id: \.self) { Text(verbatim: $0).font(.caption2.monospaced()).foregroundColor(.secondary) }
        }
        // Without this the list cuts long names although the row has room.
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityElement(children: .combine)
    }

    /// "5,000 frames kept, 210 older not kept".
    static func keptText(_ kept: Int, notKept: Int) -> String {
        "\(BluetoothCardRows.grouped(kept)) frames kept, \(BluetoothCardRows.grouped(notKept)) older not kept"
    }

    /// Writes to the temporary directory only and removes the file once the share sheet finishes.
    private func export(_ format: Format) {
        let records = bluetooth.log, notKept = bluetooth.logNotKept
        guard !records.isEmpty else { showExportError = true; return }
        let fm = FileManager.default
        let stem = BLEAdvertisementLogExport.fileStem(now: Date())
        let url: URL
        do {
            switch format {
            case .json:
                url = fm.temporaryDirectory.appendingPathComponent("\(stem).json")
                try? fm.removeItem(at: url)
                try BLEAdvertisementLogExport.json(records, notKept: notKept).write(to: url, options: BLEAdvertisementLogExport.writeOptions)
            case .csv:
                url = fm.temporaryDirectory.appendingPathComponent("\(stem).csv")
                try? fm.removeItem(at: url)
                try Data(BLEAdvertisementLogExport.csv(records, notKept: notKept).utf8).write(to: url, options: BLEAdvertisementLogExport.writeOptions)
            }
        } catch {
            showExportError = true
            return
        }

        Task {
            if await SharePresenter.share([url], removing: [url]) == .completed { coordinator.noteSuccess(.share) }
        }
    }
}
