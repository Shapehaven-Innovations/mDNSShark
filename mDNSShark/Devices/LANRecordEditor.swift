// mDNSShark/Devices/LANRecordEditor.swift
import SwiftUI

/// The symbols the icon picker offers. Choosing none keeps the detected type's icon.
enum LANIconChoices {
    static let symbols = ["tv", "lightbulb", "laptopcomputer", "desktopcomputer", "iphone", "ipad", "printer", "wifi.router",
                          "hifispeaker", "video", "externaldrive.connected.to.line.below", "gamecontroller", "server.rack",
                          "lock", "house", "car", "bed.double", "figure.child", "star"]
}

/// The one field set for describing a LAN device: name, optional icon, notes, type, status, and for this phone its Wi-Fi address.
/// Shown in a sheet from the card swipe and inline in the detail Saved card.
struct LANRecordEditor: View {
    @Binding var draft: LANEdit
    /// The raw network name, shown as the name field's placeholder.
    let rawName: String
    let isOwnPhone: Bool
    /// The type the scan detects; the Type picker starts here and an override is stored only when another type is chosen.
    var detectedType: DeviceType = .unknown

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            field("Name") {
                TextField(rawName, text: $draft.name)
                    .textFieldStyle(.roundedBorder)
                    .autocorrectionDisabled()
                    .accessibilityLabel("Name")
            }
            field("Icon (optional)") {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 44), spacing: 8)], alignment: .leading, spacing: 8) {
                    ForEach(LANIconChoices.symbols, id: \.self) { symbol in
                        Button { draft.icon = draft.icon == symbol ? nil : symbol } label: { Image(systemName: symbol).frame(minWidth: 28, minHeight: 36) }
                            .buttonStyle(.bordered)
                            .tint(draft.icon == symbol ? AppColors.info : .secondary)
                            .accessibilityLabel(symbol)
                            .accessibilityAddTraits(draft.icon == symbol ? .isSelected : [])
                            .accessibilityHint(draft.icon == symbol ? "Tap again to use the detected icon" : "")
                    }
                }
                Text("Tap the chosen icon again to go back to the detected one.").font(.caption).foregroundColor(.secondary)
            }
            field("Notes") {
                TextField("Notes", text: $draft.notes, axis: .vertical)
                    .lineLimit(3...8)
                    .textFieldStyle(.roundedBorder)
            }
            field("Type") {
                Picker("Type", selection: Binding(
                    get: { Self.chosenType(override: draft.typeOverride, detected: detectedType) },
                    set: { draft.typeOverride = Self.typeOverride(choosing: $0, detected: detectedType) })) {
                    ForEach(Self.typeChoices(detected: detectedType, override: draft.typeOverride), id: \.self) { Text($0.label).tag($0) }
                }
                .pickerStyle(.menu)
                .labelsHidden()
                .accessibilityLabel("Type")
                Text("Follows what the scan detects unless you pick another type").font(.caption).foregroundColor(.secondary)
            }
            if isOwnPhone {
                field("Wi-Fi address of this phone (optional)") {
                    TextField("aa:bb:cc:dd:ee:ff", text: $draft.enteredMAC)
                        .textFieldStyle(.roundedBorder)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.body.monospaced())
                    Text("iOS does not let apps read it. Copy it from Settings, Wi-Fi, (i), then paste. Shown as \"entered by you\".")
                        .font(.caption).foregroundColor(.secondary)
                }
            }
            field("Status") {
                Picker("Status", selection: $draft.known) {
                    Text("Not set").tag(Bool?.none)
                    Text("Known").tag(Bool?.some(true))
                    Text("Unrecognized").tag(Bool?.some(false))
                }
                .pickerStyle(.menu)
                .labelsHidden()
                .accessibilityLabel("Status")
            }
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

    /// Every type, with Unknown only when it is what the scan detects.
    static func typeChoices(detected: DeviceType, override: String?) -> [DeviceType] {
        let current = chosenType(override: override, detected: detected)
        return DeviceType.allCases.filter { $0 != .unknown || detected == .unknown || current == .unknown }
    }

    private func field<Content: View>(_ label: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.caption).foregroundColor(.secondary)
            content()
        }
    }

    /// The draft a device starts with: what is saved, or empty.
    static func draft(for device: DiscoveredDevice) -> LANEdit {
        LANEdit(name: device.saved?.name ?? "", icon: device.saved?.icon, notes: device.saved?.notes ?? "",
                enteredMAC: device.saved?.enteredMAC ?? "",
                typeOverride: device.saved?.typeOverride.flatMap { $0 == device.deviceType.rawValue ? nil : $0 },
                known: device.saved?.known)
    }
}

/// The swipe's sheet: Cancel, Save, and the editor. Shows why saving failed, or why editing is off.
struct LANRecordEditSheet: View {
    @EnvironmentObject var lanInventory: LANInventory
    @Environment(\.dismiss) private var dismiss
    let device: DiscoveredDevice
    let isOwnPhone: Bool
    @State private var draft: LANEdit
    @State private var errorMessage: String?

    init(device: DiscoveredDevice, isOwnPhone: Bool) {
        self.device = device
        self.isOwnPhone = isOwnPhone
        _draft = State(initialValue: LANRecordEditor.draft(for: device))
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text(verbatim: "\(device.hostname) · \(device.ipAddress)").font(.caption).foregroundColor(.secondary)
                    if case .disabled(let reason) = lanInventory.editAvailability(forRow: device.id) {
                        Text(reason).font(.subheadline).foregroundColor(.secondary)
                    }
                    LANRecordEditor(draft: $draft, rawName: device.hostname, isOwnPhone: isOwnPhone, detectedType: device.deviceType)
                    if let errorMessage { Text(errorMessage).font(.caption).foregroundColor(AppColors.critical) }
                }
                .padding()
            }
            .navigationTitle("Edit Device")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        switch lanInventory.save(draft, forRow: device.id) {
                        case .success: dismiss()
                        case .failure(let error): errorMessage = error.message
                        }
                    }
                    .bold()
                    .disabled(lanInventory.editAvailability(forRow: device.id) != .available)
                }
            }
        }
        .presentationDetents([.large])
    }
}
