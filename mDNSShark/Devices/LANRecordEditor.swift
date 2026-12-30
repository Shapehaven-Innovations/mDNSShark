// mDNSShark/Devices/LANRecordEditor.swift
import SwiftUI

/// The symbols the icon picker offers. Choosing none keeps the detected type's icon.
enum LANIconChoices {
    static let symbols = ["tv", "cpu", "lightbulb", "laptopcomputer", "desktopcomputer", "iphone", "ipad", "printer", "wifi.router",
                          "hifispeaker", "video", "externaldrive.connected.to.line.below", "gamecontroller", "server.rack",
                          "lock", "house", "car", "bed.double", "figure.child", "star"]

    /// What VoiceOver says for each symbol.
    static let names = ["tv": "TV", "cpu": "Smart device", "lightbulb": "Light bulb", "laptopcomputer": "Laptop", "desktopcomputer": "Desktop computer", "iphone": "iPhone",
                        "ipad": "iPad", "printer": "Printer", "wifi.router": "Router", "hifispeaker": "Speaker", "video": "Camera",
                        "externaldrive.connected.to.line.below": "Network storage", "gamecontroller": "Game console", "server.rack": "Server",
                        "lock": "Lock", "house": "House", "car": "Car", "bed.double": "Bed", "figure.child": "Child", "star": "Star"]
}

/// The one field set for describing a LAN device: name, type, optional icon, notes, status, and for this phone
/// its Wi-Fi address. Renders as `Form` sections; `LANRecordEditSheet` is the only place that shows it.
struct LANRecordEditor: View {
    @Binding var draft: LANEdit
    /// The raw network name, shown as the name field's placeholder.
    let rawName: String
    let isOwnPhone: Bool
    /// The type the scan detects; the Type picker starts here and an override is stored only when another type is chosen.
    var detectedType: DeviceType = .unknown
    /// Shown above the first group, normally the host and address.
    var header: String?

    static let macHelp = "iOS does not let apps read it. Copy it from Settings, Wi-Fi, (i), then paste. "
        + "Shown as \"entered by you\"."

    private var chosenType: DeviceType { Self.chosenType(override: draft.typeOverride, detected: detectedType) }
    private var followsScan: Bool { draft.typeOverride == nil }

    var body: some View {
        Section {
            LabeledContent("Name") {
                TextField(rawName, text: $draft.name)
                    .multilineTextAlignment(.trailing)
                    .autocorrectionDisabled()
                    .accessibilityLabel("Name")
            }
            typeMenu
        } header: {
            if let header { Text(verbatim: header).textCase(nil) }
        } footer: {
            Text(followsScan ? "Follows what the scan detects unless you pick another type."
                             : "Set by you. Choose \(detectedType.label) to follow the scan again.")
        }

        Section {
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 44), spacing: 8)], alignment: .leading, spacing: 8) {
                ForEach(LANIconChoices.symbols, id: \.self) { symbol in iconButton(symbol) }
            }
            .padding(.vertical, 4)
        } header: {
            Text("Icon")
        } footer: {
            Text(draft.icon == nil ? "Optional. Without a choice the detected type's icon is used."
                                   : "Tap the chosen icon again to go back to the detected one.")
        }

        Section("Notes") {
            TextField("Where it is, who owns it, anything worth remembering", text: $draft.notes, axis: .vertical)
                .lineLimit(3...8)
                .accessibilityLabel("Notes")
        }

        Section {
            Picker("Status", selection: $draft.known) {
                Text("Not set").tag(Bool?.none)
                Text("Known").tag(Bool?.some(true))
                Text("Unrecognized").tag(Bool?.some(false))
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .accessibilityLabel("Status")
            // The segmented control is its own capsule; a row card around it reads as a second one.
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets())
        } header: {
            Text("Status")
        } footer: {
            statusFooter
        }

        if isOwnPhone {
            Section {
                HStack(spacing: 12) {
                    TextField("aa:bb:cc:dd:ee:ff", text: $draft.enteredMAC)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.asciiCapable)
                        .font(.body.monospaced())
                        .accessibilityLabel("Wi-Fi address")
                    PasteButton(payloadType: String.self) { strings in
                        guard let pasted = strings.first else { return }
                        draft.enteredMAC = pasted.trimmingCharacters(in: .whitespacesAndNewlines)
                    }
                    .buttonBorderShape(.capsule)
                    .labelStyle(.titleAndIcon)
                    .tint(AppColors.info)
                }
            } header: {
                Text("Wi-Fi address of this phone")
            } footer: {
                macFooter
            }
        }
    }

    /// The Type row: a grey Detected capsule while the record follows the scan, then the symbol, the value and
    /// the menu chevrons.
    private var typeMenu: some View {
        Menu {
            Picker("Type", selection: Binding(
                get: { chosenType },
                set: { draft.typeOverride = Self.typeOverride(choosing: $0, detected: detectedType) })) {
                ForEach(Self.typeChoices(detected: detectedType, override: draft.typeOverride), id: \.self) { type in
                    let title = type == detectedType ? "\(type.label) (detected)" : type.label
                    Label(title, systemImage: type.symbol).tag(type)
                }
            }
            .pickerStyle(.inline)
        } label: {
            HStack(spacing: 6) {
                Text("Type").foregroundStyle(.primary)
                Spacer(minLength: 8)
                if followsScan { AppBadge(text: "Detected", color: AppColors.Badge.neutral) }
                Image(systemName: chosenType.symbol).foregroundStyle(.secondary)
                Text(chosenType.label).foregroundStyle(.primary)
                Image(systemName: "chevron.up.chevron.down")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            // The whole row opens the menu, not only the value.
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Type")
        .accessibilityValue(followsScan ? "\(chosenType.label), detected" : chosenType.label)
    }

    private func iconButton(_ symbol: String) -> some View {
        let selected = draft.icon == symbol
        return Button { draft.icon = selected ? nil : symbol } label: {
            Image(systemName: symbol)
                .font(.body)
                .frame(maxWidth: .infinity, minHeight: 44)
                .background(RoundedRectangle(cornerRadius: 8)
                    .fill(selected ? AppColors.info.opacity(0.18) : Color(.tertiarySystemFill)))
                .foregroundStyle(selected ? AppColors.info : .secondary)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(LANIconChoices.names[symbol] ?? symbol)
        .accessibilityAddTraits(selected ? .isSelected : [])
        .accessibilityHint(selected ? "Tap again to use the detected icon" : "")
    }

    @ViewBuilder private var statusFooter: some View {
        switch draft.known {
        case nil: Text("Optional. Nothing is shown on the device until you mark it.")
        case true?: statusLine(AppColors.secure, "Known: a device you recognize.")
        case false?: statusLine(AppColors.critical, "Unrecognized: the device shows a red Unrecognized badge.")
        }
    }

    private func statusLine(_ color: Color, _ text: String) -> some View {
        HStack(spacing: 6) {
            Circle().fill(color).frame(width: 8, height: 8)
            Text(text)
        }
    }

    /// Checks the typed address as the user types, with the same rules Save applies.
    @ViewBuilder private var macFooter: some View {
        let typed = draft.enteredMAC.trimmingCharacters(in: .whitespacesAndNewlines)
        VStack(alignment: .leading, spacing: 4) {
            if !typed.isEmpty {
                if let normalized = LANMatcher.normalizeMAC(typed) {
                    HStack(spacing: 5) {
                        Image(systemName: "checkmark").font(.caption.weight(.semibold))
                        Text("Saved as ") + Text(normalized).monospaced() + Text(".")
                    }
                    .foregroundStyle(AppColors.secureText)
                } else {
                    Text(LANEditError.forMAC(typed).message).foregroundStyle(AppColors.criticalText)
                }
            }
            Text(Self.macHelp)
        }
    }

    /// The type to store for a pick: nothing when it is the detected type, so the record keeps following the scan.
    static func typeOverride(choosing type: DeviceType, detected: DeviceType) -> String? {
        type == detected ? nil : type.rawValue
    }

    /// The type the picker shows: the stored override, else the detected one.
    static func chosenType(override: String?, detected: DeviceType) -> DeviceType {
        override.flatMap(DeviceType.init(rawValue:)) ?? detected
    }

    /// Every type, with None only when it is what the scan detects.
    static func typeChoices(detected: DeviceType, override: String?) -> [DeviceType] {
        let current = chosenType(override: override, detected: detected)
        return DeviceType.allCases.filter { $0 != .unknown || detected == .unknown || current == .unknown }
    }

    /// The draft a device starts with: what is saved, or empty.
    static func draft(for device: DiscoveredDevice) -> LANEdit {
        LANEdit(name: device.saved?.name ?? "", icon: device.saved?.icon, notes: device.saved?.notes ?? "",
                enteredMAC: device.saved?.enteredMAC ?? "",
                typeOverride: device.saved?.typeOverride.flatMap { $0 == device.deviceType.rawValue ? nil : $0 },
                known: device.saved?.known)
    }

    /// The draft for a saved record with no live row.
    static func draft(for record: LANRecord) -> LANEdit {
        LANEdit(name: record.userName ?? "", icon: record.icon, notes: record.notes,
                enteredMAC: record.enteredMAC ?? "",
                typeOverride: record.typeOverride.flatMap { $0 == record.lastObserved.type ? nil : $0 },
                known: record.known)
    }
}

/// The Edit Device sheet: Cancel, Save, and the editor in a grouped form. Shows why editing is off at the top,
/// or why saving failed at the bottom. Presented from the card swipe, the detail Saved card and the offline
/// Saved detail.
struct LANRecordEditSheet: View {
    /// What the sheet edits: a live row, or a saved record with no live row.
    private enum Target {
        case row(DiscoveredDevice, isOwnPhone: Bool)
        case record(LANRecord)
    }

    @EnvironmentObject var lanInventory: LANInventory
    @Environment(\.dismiss) private var dismiss
    private let target: Target
    /// A row id no binding holds, so `editAvailability` reports only store-wide reasons for a record.
    private let unboundRow = UUID()
    @State private var draft: LANEdit
    @State private var errorMessage: String?

    init(device: DiscoveredDevice, isOwnPhone: Bool) {
        target = .row(device, isOwnPhone: isOwnPhone)
        _draft = State(initialValue: LANRecordEditor.draft(for: device))
    }

    init(record: LANRecord) {
        target = .record(record)
        _draft = State(initialValue: LANRecordEditor.draft(for: record))
    }

    private var availability: LANEditAvailability {
        switch target {
        case .row(let device, _): return lanInventory.editAvailability(forRow: device.id)
        case .record: return lanInventory.editAvailability(forRow: unboundRow)
        }
    }

    private var subtitle: String {
        switch target {
        case .row(let device, _): return "\(device.hostname) · \(device.ipAddress)"
        case .record(let record):
            return [record.lastObserved.name, record.lastObserved.ip].compactMap { $0 }.joined(separator: " · ")
        }
    }

    private var rawName: String {
        switch target {
        case .row(let device, _): return device.hostname
        case .record(let record): return record.lastObserved.name ?? record.lastObserved.ip ?? ""
        }
    }

    private var isOwnPhone: Bool {
        if case .row(_, let own) = target { return own }
        return false
    }

    private var detectedType: DeviceType {
        switch target {
        case .row(let device, _): return device.deviceType
        case .record(let record): return record.lastObserved.type.flatMap(DeviceType.init(rawValue:)) ?? .unknown
        }
    }

    var body: some View {
        let availability = self.availability
        NavigationStack {
            Form {
                if case .disabled(let reason) = availability {
                    Section {
                        Label { Text(reason) } icon: { Image(systemName: "lock") }
                            .font(.body)
                            .foregroundStyle(.secondary)
                    } header: {
                        Text(verbatim: subtitle).textCase(nil)
                    }
                }
                LANRecordEditor(draft: $draft, rawName: rawName, isOwnPhone: isOwnPhone, detectedType: detectedType,
                                header: availability == .available ? subtitle : nil)
                    .disabled(availability != .available)
                if let errorMessage {
                    Section {
                    } footer: {
                        Label { Text(errorMessage) } icon: { Image(systemName: "exclamationmark.circle") }
                            .foregroundStyle(AppColors.criticalText)
                    }
                }
            }
            .navigationTitle("Edit Device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        switch save() {
                        case .success: dismiss()
                        case .failure(let error):
                            errorMessage = error.message
                            // The message sits at the bottom, where the keyboard would cover it.
                            UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
                        }
                    }
                    .bold()
                    .disabled(availability != .available)
                }
            }
        }
        .presentationDetents([.large])
    }

    private func save() -> Result<Void, LANEditError> {
        switch target {
        case .row(let device, _): return lanInventory.save(draft, forRow: device.id)
        case .record(let record): return lanInventory.save(draft, forRecord: record.id)
        }
    }
}
