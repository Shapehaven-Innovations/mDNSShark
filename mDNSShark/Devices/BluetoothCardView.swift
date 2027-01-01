// mDNSShark/Devices/BluetoothCardView.swift
import SwiftUI
import DeviceFingerprint

/// The Bluetooth card on the peripheral detail screen: advertised facts, inferences and the on-request device information.
struct BluetoothCardView: View {
    let peripheral: BLEPeripheral
    /// The device on the network that shares an address or HomeKit ID with this one.
    var network: String?
    var onReadInfo: (() -> Void)? = nil

    static let inferredCaption = "inferred, not confirmed"

    var body: some View {
        CardView {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 6) {
                    Image(systemName: BluetoothSymbol.name).foregroundColor(AppColors.info).accessibilityHidden(true)
                    Text("Bluetooth")
                }
                .font(.body.weight(.semibold))
                .accessibilityAddTraits(.isHeader)
                Divider()
                broadcast(peripheral)
                // Redrawn now and then, because a value becomes old without a new frame.
                TimelineView(.periodic(from: .now, by: 10)) { context in
                    VStack(alignment: .leading, spacing: 10) { facts(peripheral, now: context.date) }
                }
                Divider()
                if peripheral.hasSignal || peripheral.kind != .unknown {
                    inferred(peripheral)
                    Divider()
                }
                deviceInformation(peripheral)
            }
        }
    }

    // MARK: Broadcast values

    @ViewBuilder private func broadcast(_ p: BLEPeripheral) -> some View {
        let sensor = p.parsed.sensor.flatMap { $0.isEncrypted || !$0.values.isEmpty ? $0 : nil }
        if sensor != nil || p.parsed.earbudBattery != nil {
            Text("Broadcast by the device").font(.body.weight(.semibold)).accessibilityAddTraits(.isHeader)
            if let sensor {
                if sensor.isEncrypted { DetailRow(label: "Values", value: "Encrypted by the device") }
                ForEach(Array(sensor.values.enumerated()), id: \.offset) { DetailRow(label: $0.element.label, value: $0.element.text) }
                Text("Read from its \(sensor.format) broadcast, without connecting. Raw bytes are below.").font(.body).foregroundColor(.secondary)
            }
            if let battery = p.parsed.earbudBattery {
                DetailRow(label: "Battery", value: battery.text)
                if battery.isInferred {
                    Text("Inferred from open source research, not Apple documentation.").font(.body).foregroundColor(.secondary)
                }
            }
            Divider()
        }
    }

    // MARK: Facts

    @ViewBuilder private func facts(_ p: BLEPeripheral, now: Date) -> some View {
        rows(BluetoothCardRows.facts(p, now: now, network: network, maker: OUIDatabase.shared.manufacturer(for:)))
        if p.hasSignal {
            DetailRow(label: "RSSI", value: "\(p.rssi) dBm")
            RSSISparkline(samples: p.rssiHistory.samples)
            if let note = BluetoothCardRows.historyNote(p.rssiHistory) { Text(note).font(.body).foregroundColor(.secondary) }
        }
        ForEach(BluetoothCardRows.groups(p.details + BluetoothCardRows.systemDetails(p, maker: OUIDatabase.shared.manufacturer(for:)), now: now)) { group in
            ReceivedGroup(group: group) { detailRow($0) }
            if (group.main + group.more).contains(where: { $0.basis == .observed }) {
                Text(Self.inferredCaption).font(.body).foregroundColor(.secondary)
            }
        }
        fold("Raw data", BluetoothCardRows.raw(p, now: now))
        // An audio device or controller that only the system told about has none.
        if !p.isSystemOnly {
            ReceivedFold(title: "Identifiers: \(p.identifierTraces.count)") {
                DetailRow(label: "Fingerprint", value: p.fingerprint == nil && p.parsed.stableAddress != nil ? "The address the device sends in its frames" : Self.fingerprintText(p.fingerprint), literal: true)
                DetailRow(label: "Identifiers", value: Self.identifiersText(p), literal: true)
            }
        }
        DetailRow(label: "First seen", value: p.firstSeen.formatted(date: .omitted, time: .standard))
        DetailRow(label: "Last seen", value: p.lastSeen.formatted(date: .omitted, time: .standard))
    }

    private func rows(_ rows: [BluetoothCardRows.Row]) -> some View {
        ForEach(Array(rows.enumerated()), id: \.offset) { DetailRow(label: $1.label, value: $1.value, literal: true) }
    }

    /// One line takes no more room than its fold, so it is shown instead.
    @ViewBuilder private func fold(_ title: String, _ lines: [BluetoothCardRows.Row]) -> some View {
        if lines.count > 1 { ReceivedFold(title: "\(title): \(lines.count)") { rows(lines) } } else { rows(lines) }
    }

    private func detailRow(_ detail: BLEDetail) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            DetailRow(label: detail.label, value: detail.value, literal: true)
            if let raw = detail.raw {
                Text(verbatim: "Bytes: \(raw)").font(.caption.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
            }
        }
    }

    // MARK: Inferred

    @ViewBuilder private func inferred(_ p: BLEPeripheral) -> some View {
        Text("Inferred").font(.body.weight(.semibold)).accessibilityAddTraits(.isHeader)
        if p.kind != .unknown { inferredRow("Type guess: \(p.typeLabel)", detail: p.kindReason) }
        if !p.parsed.continuity.isEmpty {
            let labels = p.parsed.continuity.map { $0.type?.label ?? String(format: "Type 0x%02X", $0.rawType) }
            inferredRow("Apple Continuity: \(labels.joined(separator: ", "))", detail: nil)
        }
        if let cdp = p.parsed.cdp {
            let kind = cdp.deviceTypeLabel ?? "device type \(cdp.deviceType)"
            inferredRow("Microsoft beacon: \(kind)", detail: "Its address and hash change constantly, so it cannot be tied to one device across rotations")
        }
        if let hint = p.parsed.continuityModelHint { inferredRow("Model hint: \(hint)", detail: nil) }
        if let model = p.parsed.fastPair?.modelID { inferredRow(String(format: "Fast Pair model ID: 0x%06X", model), detail: nil) }
        if let m = p.parsed.matter {
            inferredRow(String(format: "Matter vendor 0x%04X, product 0x%04X, discriminator %d", m.vendorID, m.productID, m.discriminator), detail: nil)
        }
        if p.hasSignal { inferredRow("Distance: \(p.distance.label)", detail: nil) }
    }

    private func inferredRow(_ title: String, detail: String?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.body)
            if let detail { Text(detail).font(.body).foregroundColor(.secondary) }
            Text(Self.inferredCaption).font(.body).foregroundColor(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

    // MARK: Device information

    @ViewBuilder private func deviceInformation(_ p: BLEPeripheral) -> some View {
        if let info = p.deviceInfo {
            Text("Device information (read on request)").font(.body.weight(.semibold)).accessibilityAddTraits(.isHeader)
            if info.isEmpty {
                Text("The device returned no Device Information, Battery or Heart Rate values.").font(.body).foregroundColor(.secondary)
            }
            if let v = info.manufacturer { DetailRow(label: "Manufacturer", value: v, selectable: true) }
            if let v = info.model { DetailRow(label: "Model", value: v, selectable: true) }
            if let v = info.firmware { DetailRow(label: "Firmware", value: v, selectable: true) }
            if let v = info.batteryPercent { DetailRow(label: "Battery", value: "\(v)%") }
            if let v = info.heartRateBPM { DetailRow(label: "Heart rate", value: "\(v) bpm") }
        } else if p.isSystemOnly {
            Text("Read device info is offered only for Bluetooth Low Energy devices.").font(.body).foregroundColor(.secondary)
        } else if !p.parsed.kind.offersDeviceInfoRead {
            Text("Read device info is not offered for trackers or Find My beacons.").font(.body).foregroundColor(.secondary)
        } else if p.fields.isConnectable != false, let onReadInfo {
            Button(action: onReadInfo) {
                if p.readState == .reading {
                    HStack(spacing: 6) { ProgressView(); Text("Reading device info") }
                } else {
                    Text("Read device info")
                }
            }
            .buttonStyle(.bordered).controlSize(.large)
            .disabled(p.readState == .reading)
            .accessibilityHint("Asks before connecting once to read Device Information, Battery and one heart rate measurement")
            if case .failed(let error) = p.readState {
                Text(Self.failureText(error)).font(.body).foregroundColor(.secondary)
            }
        }
    }

    // MARK: Formatting

    /// What this row merges on, or why it cannot merge when a rotated address arrives.
    static func fingerprintText(_ fingerprint: BLEFingerprint?) -> String {
        guard let key = fingerprint?.key else { return "None (no name, Matter or Fast Pair data, so a new address becomes a new row)" }
        switch key {
        case let .matter(vendor, product, discriminator):
            return String(format: "Matter 0x%04X / 0x%04X / %d", vendor, product, discriminator)
        case let .fastPair(model):
            return String(format: "Fast Pair model 0x%06X", model)
        case let .name(name, company):
            return "Name \(name), company \(company.map { String(format: "0x%04X", $0) } ?? "none")"
        }
    }

    /// One line per CoreBluetooth identifier the row holds, newest first, so a split or merge can be traced.
    static func identifiersText(_ p: BLEPeripheral) -> String {
        p.identifierTraces.sorted { $0.value.joinedAt > $1.value.joinedAt }.map { id, trace in
            "\(id.uuidString.prefix(8)) joined \(trace.joinedAt.formatted(date: .omitted, time: .standard)), \(trace.hasAdvertised ? "\(trace.lastRSSI) dBm" : "connected, not heard")"
        }.joined(separator: "\n")
    }

    /// A cancelled read also arrives as `.timedOut`, so that text does not claim a timeout.
    static func failureText(_ error: BLEReadError) -> String {
        switch error {
        case .notFound: return "The device could not be found."
        case .connectFailed: return "Could not connect to the device."
        case .timedOut: return "The read did not finish. It ran out of time or was interrupted."
        case .noServices: return "The device does not offer Device Information or Battery."
        case .poweredOff: return "Bluetooth is off or unavailable."
        case .busy: return "Another read is running."
        case .notOffered: return "Read device info is not offered for this kind of device."
        }
    }
}
