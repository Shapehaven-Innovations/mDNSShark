// Type or scan an FCC ID. A scanned ID is confirmed before it is saved.
import SwiftUI
import AVFoundation
import VisionKit

struct FCCEntryView: View {
    let onSave: (String?, Bool) -> Result<Void, LANEditError>

    private enum Step { case type, scan, confirm }
    private enum ScanProblem { case denied, unavailable }

    private let isNew: Bool

    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @State private var step = Step.type
    @State private var text: String
    @State private var isModule: Bool
    @State private var errorMessage: String?
    /// Why scanning could not start, nil until it has been tried.
    @State private var scanProblem: ScanProblem?

    init(current: String, currentIsModule: Bool, onSave: @escaping (String?, Bool) -> Result<Void, LANEditError>) {
        self.onSave = onSave
        isNew = current.isEmpty
        _text = State(initialValue: current)
        _isModule = State(initialValue: currentIsModule)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    switch step {
                    case .type: typing
                    case .scan: scanning
                    case .confirm: confirming
                    }
                }
                .padding(.horizontal, 20)
                .padding(.vertical, 16)
            }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    switch step {
                    case .type: Button("Cancel") { dismiss() }
                    case .scan: Button("Cancel") { step = .type }
                    case .confirm: Button("Rescan") { errorMessage = nil; step = .scan }
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if step != .scan { Button("Save", action: save) }
                }
            }
        }
        .presentationDragIndicator(.visible)
    }

    private var title: String {
        switch step {
        case .type: isNew ? "Add FCC ID" : "Edit FCC ID"
        case .scan: "Scan label"
        case .confirm: "Check the ID"
        }
    }

    private var idField: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextField("FCC ID", text: $text)
                .font(.title3.monospaced().weight(.semibold))
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
                .padding(14)
                .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 12))
                .onSubmit(save)
            if let errorMessage { Text(errorMessage).font(.body).foregroundStyle(AppColors.criticalText) }
        }
    }

    @ViewBuilder private var typing: some View {
        idField
        Toggle("Label says \"Contains FCC ID\"", isOn: $isModule)
        Button(action: startScan) {
            Text("Scan label").fontWeight(.semibold).frame(maxWidth: .infinity)
        }
        .buttonStyle(.bordered)
        .controlSize(.large)
        if !DataScannerViewController.isSupported {
            note("This device cannot scan text. Type the ID instead.")
        } else if scanProblem == .unavailable {
            note("Scanning is not available right now. Type the ID instead.")
        } else if scanProblem == .denied {
            note("Camera access is off. Type the ID, or turn the camera on in Settings.")
            Button("Open Settings") {
                if let url = URL(string: UIApplication.openSettingsURLString) { openURL(url) }
            }
        }
        VStack(alignment: .leading, spacing: 8) {
            Text("Where to find it").font(.body.weight(.semibold))
            bullet("Sticker on the underside or back")
            bullet("Manual, box, or inside the battery door")
            bullet("Devices with screens: Settings, then About or Regulatory")
        }
        note("Some devices have none, especially wired-only ones or those not sold in the US.")
    }

    @ViewBuilder private var scanning: some View {
        FCCLabelScanner { match in
            text = match.id
            isModule = match.isModule
            errorMessage = nil
            step = .confirm
        }
        .frame(height: 320)
        .clipShape(RoundedRectangle(cornerRadius: 12))
        note("Point the camera at the text \"FCC ID\". Text is read on this iPhone and no image is saved.")
    }

    @ViewBuilder private var confirming: some View {
        idField
        Toggle("Label says \"Contains FCC ID\"", isOn: $isModule)
        note("Compare with the label. Scans can mix up 0 and O, or 1 and I.")
    }

    private func note(_ text: String) -> some View {
        Text(text).font(.body).foregroundStyle(.secondary)
    }

    private func bullet(_ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(verbatim: "•").accessibilityHidden(true)
            Text(text)
        }
    }

    private func startScan() {
        guard DataScannerViewController.isSupported else { return }
        Task {
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            // isAvailable also covers a camera restriction, which Settings for this app cannot lift.
            if granted, DataScannerViewController.isAvailable {
                scanProblem = nil
                errorMessage = nil
                step = .scan
            } else {
                scanProblem = AVCaptureDevice.authorizationStatus(for: .video) == .denied ? .denied : .unavailable
            }
        }
    }

    private func save() {
        let id = FCCID.normalize(text)
        guard FCCID.isValid(id) else {
            errorMessage = "That does not look like an FCC ID. Check the label."
            return
        }
        switch onSave(id, isModule) {
        case .success: dismiss()
        case .failure(let error): errorMessage = error.message
        }
    }
}

/// Live text recognition that reports the first captioned FCC ID it reads.
private struct FCCLabelScanner: UIViewControllerRepresentable {
    let onMatch: (FCCID.Match) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onMatch: onMatch) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.text()], qualityLevel: .accurate,
                                                recognizesMultipleItems: true, isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        if !scanner.isScanning { try? scanner.startScanning() }
    }

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.stopScanning()
    }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private let onMatch: (FCCID.Match) -> Void
        private var reported = false

        init(onMatch: @escaping (FCCID.Match) -> Void) { self.onMatch = onMatch }

        func dataScanner(_ scanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            read(allItems)
        }

        func dataScanner(_ scanner: DataScannerViewController, didUpdate updatedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            read(allItems)
        }

        /// The caption and the code can arrive as separate items, so they are read together.
        private func read(_ items: [RecognizedItem]) {
            guard !reported else { return }
            let text = items.compactMap { item in
                if case .text(let found) = item { return found.transcript }
                return nil
            }.joined(separator: "\n")
            guard let match = FCCID.scan(text) else { return }
            reported = true
            onMatch(match)
        }
    }
}
