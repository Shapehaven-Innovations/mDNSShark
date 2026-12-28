// mDNSShark/Shared/Exports.swift
import SwiftUI

/// The formats a tab can share. Plain text is free; the others are part of Pro Tools.
enum ExportFormat: String, CaseIterable, Identifiable {
    case csv, json, text, pdf

    static let devices: [ExportFormat] = [.csv, .json, .text]
    static let report: [ExportFormat] = [.text, .pdf]

    var id: String { rawValue }
    var needsProTools: Bool { self != .text }

    var label: String {
        switch self {
        case .csv: return "Spreadsheet (CSV)"
        case .json: return "JSON"
        case .text: return "Text"
        case .pdf: return "PDF"
        }
    }

    func title(hasProTools: Bool) -> String { needsProTools && !hasProTools ? "\(label), Pro Tools" : label }
}

/// What a tab with exports has open.
struct ExportState {
    enum Sheet: Identifiable {
        case share(id: UUID, items: [Any], file: URL?)
        case proTools

        var id: String {
            switch self {
            case .share(let id, _, _): return id.uuidString
            case .proTools: return "proTools"
            }
        }
    }

    var isChoosing = false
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
    /// The format question, then the share sheet or the Pro Tools paywall. `export` makes the chosen format and is only called for an unlocked one.
    func exports(_ title: String, formats: [ExportFormat], kind: String, state: Binding<ExportState>, export: @escaping (ExportFormat) -> Void) -> some View {
        modifier(ExportsModifier(title: title, formats: formats, kind: kind, state: state, export: export))
    }
}

private struct ExportsModifier: ViewModifier {
    @EnvironmentObject private var coordinator: AppCoordinator
    @ObservedObject private var purchase = PurchaseManager.shared
    let title: String
    let formats: [ExportFormat]
    let kind: String
    @Binding var state: ExportState
    let export: (ExportFormat) -> Void
    @State private var chosen: ExportFormat?
    /// The file behind the open share sheet, deleted when the sheet closes.
    @State private var sharedFile: URL?

    func body(content: Content) -> some View {
        content
            .confirmationDialog(title, isPresented: $state.isChoosing, titleVisibility: .visible) {
                ForEach(formats) { format in
                    Button(format.title(hasProTools: purchase.hasProTools)) { chosen = format }
                }
                Button("Cancel", role: .cancel) {}
            }
            // A sheet cannot open over a dialog that is still closing.
            .onChange(of: state.isChoosing) { _, isChoosing in
                guard !isChoosing, let format = chosen else { return }
                chosen = nil
                if format.needsProTools, !purchase.hasProTools { state.sheet = .proTools } else { export(format) }
            }
            .sheet(item: $state.sheet, onDismiss: removeSharedFile) { sheet in
                switch sheet {
                case .share(_, let items, let file):
                    ShareSheet(items: items) { if $0 { coordinator.noteSuccess(.share) } }
                        .onAppear { sharedFile = file }
                case .proTools:
                    PaywallView(purchase: purchase, context: .proTools)
                }
            }
            .alert("Export failed", isPresented: $state.failed) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("The file could not be written. Check that this device has free storage.")
            }
            .onLinkArrival {
                chosen = nil
                state.closeAll()
            }
            .onAppear { ExportFile.purgeStale(kind: kind) }
    }

    private func removeSharedFile() {
        if let sharedFile { try? FileManager.default.removeItem(at: sharedFile) }
        sharedFile = nil
    }
}

/// The share button of a tab.
struct ExportButton: View {
    let label: String
    @Binding var state: ExportState

    var body: some View {
        Button { state.isChoosing = true } label: { Image(systemName: "square.and.arrow.up").font(.title3).tapTarget() }
            .buttonStyle(.borderless)
            .accessibilityLabel(label)
    }
}
