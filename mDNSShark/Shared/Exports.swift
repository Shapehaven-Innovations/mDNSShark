// mDNSShark/Shared/Exports.swift
import SwiftUI

/// The formats a tab can share. Plain text is free; the others are part of Toolkit.
enum ExportFormat: String, CaseIterable, Identifiable {
    case csv, json, text, pdf

    static let devices: [ExportFormat] = [.csv, .json, .text]
    static let report: [ExportFormat] = [.text, .pdf]

    var id: String { rawValue }
    var needsToolkit: Bool { self != .text }

    var label: String {
        switch self {
        case .csv: return "Spreadsheet (CSV)"
        case .json: return "JSON"
        case .text: return "Text"
        case .pdf: return "PDF"
        }
    }

    func title(hasToolkit: Bool) -> String { needsToolkit && !hasToolkit ? PlanName.locked(label, by: PlanName.toolkit) : label }
}

/// What a tab with exports has open.
struct ExportState {
    enum Sheet: Identifiable {
        case share(id: UUID, items: [Any], file: URL?)
        case toolkit

        var id: String {
            switch self {
            case .share(let id, _, _): return id.uuidString
            case .toolkit: return "toolkit"
            }
        }
    }

    var sheet: Sheet?
    var failed = false

    mutating func share(text: String) { sheet = .share(id: UUID(), items: [text], file: nil) }

    mutating func share(kind: String, ext: String, _ data: () throws -> Data) {
        do {
            let url = try ExportFile.write(data(), kind: kind, ext: ext)
            sheet = .share(id: UUID(), items: [url], file: url)
        } catch {
            failed = true
        }
    }

    mutating func closeAll() { self = ExportState() }
}

extension View {
    /// The share sheet or the Toolkit paywall that an `ExportButton` opens.
    func exports(kind: String, state: Binding<ExportState>) -> some View {
        modifier(ExportsModifier(kind: kind, state: state))
    }
}

private struct ExportsModifier: ViewModifier {
    @EnvironmentObject private var coordinator: AppCoordinator
    @ObservedObject private var purchase = PurchaseManager.shared
    let kind: String
    @Binding var state: ExportState
    /// The file behind the open share sheet, deleted when the sheet closes.
    @State private var sharedFile: URL?

    func body(content: Content) -> some View {
        content
            .sheet(item: $state.sheet, onDismiss: removeSharedFile) { sheet in
                switch sheet {
                case .share(_, let items, let file):
                    ShareSheet(items: items) { if $0 { coordinator.noteSuccess(.share) } }
                        .onAppear { sharedFile = file }
                case .toolkit:
                    PaywallView(purchase: purchase, context: .toolkit)
                }
            }
            .alert("Export failed", isPresented: $state.failed) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("The file could not be written. Check that this device has free storage.")
            }
            .onLinkArrival { state.closeAll() }
            .onAppear { ExportFile.purgeStale(kind: kind) }
    }

    private func removeSharedFile() {
        if let sharedFile { try? FileManager.default.removeItem(at: sharedFile) }
        sharedFile = nil
    }
}

/// The share button of a tab. A menu, because iOS 27 opens a confirmation dialog away from the button.
struct ExportButton: View {
    let label: String
    let title: String
    let formats: [ExportFormat]
    @Binding var state: ExportState
    /// Makes the chosen format; only called for an unlocked one.
    let export: (ExportFormat) -> Void
    @ObservedObject private var purchase = PurchaseManager.shared

    var body: some View {
        Menu {
            Section(title) {
                ForEach(formats) { format in
                    Button(format.title(hasToolkit: purchase.hasToolkit)) {
                        if format.needsToolkit, !purchase.hasToolkit { state.sheet = .toolkit } else { export(format) }
                    }
                }
            }
        } label: {
            Image(systemName: "square.and.arrow.up").font(.title3).tapTarget()
        }
        .buttonStyle(.borderless)
        .accessibilityLabel(label)
    }
}
