// mDNSShark/Devices/BLEPeripheralRowView.swift
import SwiftUI
import DeviceFingerprint

/// One live Bluetooth peripheral in the Devices list.
/// `now` comes from the list's single TimelineView: a TimelineView inside every List cell kept the main thread busy, so the list could not scroll.
struct BLEPeripheralRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let peripheral: BLEPeripheral
    let now: Date
    /// Nil for a row that is already saved.
    var onAdd: (() -> Void)?

    var body: some View {
        let dim = peripheral.lifecycle(now: now) == .dim
        HStack(spacing: 12) {
            AdaptiveRow(spacing: 12) {
                // Only the icon dims, so the text keeps full contrast.
                Image(systemName: peripheral.icon).font(.title2).foregroundColor(AppColors.info).frame(width: dynamicTypeSize.isAccessibilitySize ? nil : 36)
                    .opacity(dim ? Self.dimmedIconOpacity : 1)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    AdaptiveRow(spacing: 6) {
                        Text(peripheral.displayName).font(.body.weight(.semibold))
                        Image(systemName: BluetoothSymbol.name).font(.caption).foregroundColor(AppColors.info)
                            .accessibilityLabel("Bluetooth")
                    }
                    Text(Self.detailLine(company: peripheral.parsed.companyName, typeLabel: peripheral.typeLabel, readings: peripheral.parsed.sensor?.summary ?? [],
                                         connection: peripheral.connectionTexts, rssi: peripheral.hasSignal ? peripheral.rssi : nil, distance: peripheral.distance.label,
                                         lastSeenSeconds: dim ? max(0, Int(now.timeIntervalSince(peripheral.lastSeen))) : nil))
                        .font(.body).foregroundColor(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Image(systemName: "chevron.right").font(.caption).foregroundColor(.secondary).accessibilityHidden(true)
        }
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        // Same action as the leading swipe, for rows reached some other way.
        .contextMenu {
            if let onAdd { Button("Add to devices", systemImage: "plus.circle", action: onAdd) }
        }
        .accessibilityActions {
            // The combined element hides the inner buttons from VoiceOver, so Add comes back as a named action.
            if let onAdd { Button("Add to devices", action: onAdd) }
        }
    }

    static let dimmedIconOpacity = 0.4

    /// "<company> · <type> · <readings> · -86 dBm · Far", with "Last seen" replacing the proximity when the row is dimmed.
    /// A connected device says so, and has no signal strength unless it was heard.
    static func detailLine(company: String?, typeLabel: String, readings: [String] = [], connection: [String] = [], rssi: Int?, distance: String, lastSeenSeconds: Int?) -> String {
        let tail = lastSeenSeconds.map { "Last seen \($0)s ago" } ?? (rssi == nil ? nil : distance)
        return ([companyLine(company: company, typeLabel: typeLabel)].filter { !$0.isEmpty } + readings + connection + [rssi.map { "\($0) dBm" }, tail].compactMap { $0 }).joined(separator: " · ")
    }

    /// "<company> · <type>"; a type that is not known is left out.
    static func companyLine(company: String?, typeLabel: String) -> String {
        let typeKnown = typeLabel != BLEKind.unknown.label
        guard let company, !company.isEmpty else { return typeKnown ? typeLabel : "" }
        return typeKnown ? "\(company) · \(typeLabel)" : company
    }
}

/// A saved Bluetooth device that is not advertising nearby right now.
struct BLESavedDeviceRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let device: BLESavedDevice
    /// The other saved entries this one can be merged into.
    var mergeTargets: [BLESavedDevice] = []
    var onForget: () -> Void
    var onMerge: (UUID) -> Void
    @State private var confirmingForget = false

    static let notSeenText = "Saved, not seen now"

    var body: some View {
        AdaptiveRow(spacing: 12) {
            // Only the icon dims, so the text keeps full contrast.
            Image(systemName: device.icon).font(.title2).foregroundColor(AppColors.info).frame(width: dynamicTypeSize.isAccessibilitySize ? nil : 36)
                .opacity(BLEPeripheralRowView.dimmedIconOpacity)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                AdaptiveRow(spacing: 6) {
                    Text(device.displayName).font(.body.weight(.semibold))
                    Image(systemName: BluetoothSymbol.name).font(.caption).foregroundColor(AppColors.info)
                        .accessibilityLabel("Bluetooth")
                }
                let line = BLEPeripheralRowView.companyLine(company: device.companyName, typeLabel: device.typeLabel)
                if !line.isEmpty { Text(line).font(.body).foregroundColor(.secondary) }
                Text(Self.notSeenText).font(.body).foregroundColor(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .contextMenu {
            if !mergeTargets.isEmpty {
                Menu("Merge into\u{2026}") {
                    ForEach(mergeTargets) { entry in
                        Button(entry.displayName) { onMerge(entry.id) }
                    }
                }
            }
            Button("Forget", role: .destructive) { confirmingForget = true }
        }
        .accessibilityActions {
            // The context menu is hard to reach with VoiceOver, so each merge target is its own action.
            ForEach(mergeTargets) { entry in
                Button(Self.mergeActionName(entry.displayName)) { onMerge(entry.id) }
            }
            Button("Forget") { confirmingForget = true }
        }
        .confirmationDialog(Self.forgetConfirmation(name: device.displayName), isPresented: $confirmingForget, titleVisibility: .visible) {
            Button("Forget", role: .destructive, action: onForget)
            Button("Cancel", role: .cancel) {}
        }
    }

    static func mergeActionName(_ name: String) -> String { "Merge into \(name)" }

    /// Shared with the peripheral detail screen.
    static func forgetConfirmation(name: String) -> String {
        "Forget \(name)? It is removed from Devices. Its notes are deleted."
    }
}
