// mDNSShark/Devices/NFCTagView.swift
import SwiftUI
import DeviceFingerprint

/// One tag in the NFC list.
struct NFCTagRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let reading: NFCTagReading

    var body: some View {
        HStack(spacing: 12) {
            AdaptiveRow(spacing: 12) {
                Image(systemName: Self.symbol(reading.kind)).font(.title2).foregroundStyle(AppColors.info)
                    .frame(width: dynamicTypeSize.isAccessibilitySize ? nil : 36).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: reading.title.wrappingWithoutHyphens(longerThan: 20)).font(.body.weight(.semibold)).lineLimit(2).accessibilityLabel(Text(verbatim: reading.title))
                    Text(verbatim: reading.subtitle).font(.body).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary).accessibilityHidden(true)
        }
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    static func symbol(_ kind: NFCRecord.Kind?) -> String {
        switch kind {
        case .wifi: "wifi"
        case .bluetooth: BluetoothSymbol.name
        case .uri: "link"
        case .text: "text.alignleft"
        case .other, .empty, nil: "tag"
        }
    }
}

/// Starts Apple's scan sheet, and says why the last scan gave nothing.
struct NFCScanButton: View {
    let title: String
    @ObservedObject var reader: NFCTagReader

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Button { reader.scan() } label: { Text(title).frame(maxWidth: .infinity) }
                .buttonStyle(.borderedProminent).controlSize(.large).disabled(reader.isScanning)
            if let failure = reader.failure { Text(verbatim: failure).font(.body).foregroundStyle(.secondary) }
        }
    }
}

/// Everything one tag gave. Reading another tag shows that one here.
struct NFCTagView: View {
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    @EnvironmentObject private var bluetoothVM: BluetoothViewModel
    @ObservedObject var reader: NFCTagReader
    @State var tag: NFCTagReader.Tag

    var body: some View {
        let reading = tag.reading
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                TitledCard(title: "Tag") { rows(reading.lines) }
                TitledCard(title: Self.storedTitle(reading.records.count)) {
                    VStack(alignment: .leading, spacing: 10) {
                        if reading.records.isEmpty { Text("No NDEF records were read.").font(.body).foregroundStyle(.secondary) }
                        ForEach(Array(reading.records.enumerated()), id: \.offset) { index, record in
                            if index > 0 { Divider() }
                            self.record(record)
                        }
                    }
                }
                links(BLELANLink.matches(addresses: reading.addresses, peripherals: bluetoothVM.peripherals, devices: scanVM.devices))
                NFCScanButton(title: "Read another tag", reader: reader)
            }
            .padding(.horizontal).padding(.vertical, 8)
        }
        .detailScreen("NFC tag")
        .onChange(of: reader.tags.first) { _, newest in if let newest { tag = newest } }
    }

    static func storedTitle(_ count: Int) -> String { count == 0 ? "Stored on it" : "Stored on it, \(count) \(count == 1 ? "record" : "records")" }

    private func rows(_ lines: [NFCRecord.Line]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            ForEach(Array(lines.enumerated()), id: \.offset) { DetailRow(label: $1.label, value: $1.value, literal: true) }
        }
    }

    @ViewBuilder private func record(_ record: NFCRecord) -> some View {
        rows(record.lines + [.init("Record type", record.typeText)] + (record.id.isEmpty ? [] : [.init("Record ID", HexFormatting.hex(record.id))]))
        if record.payload.count > 64 {
            ReceivedFold(title: "Bytes: \(record.payload.count)") { bytes(record.payload) }
        } else if !record.payload.isEmpty {
            bytes(record.payload)
        }
    }

    private func bytes(_ data: Data) -> some View {
        Text(verbatim: "Bytes: \(HexFormatting.hex(data))").font(.body.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    @ViewBuilder private func links(_ matches: [BLELANLink.AddressMatch]) -> some View {
        if !matches.isEmpty {
            TitledCard(title: "Already in your list") {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(matches) { match in
                        NavigationLink {
                            switch match {
                            case .device(let device): DeviceDetailView(device: device)
                            case .peripheral(let p, _): BLEPeripheralDetailView(peripheralID: p.id)
                            }
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(verbatim: match.name).font(.body.weight(.semibold)).foregroundStyle(Color.primary)
                                    Text(match.reason).font(.body).foregroundStyle(.secondary)
                                }
                                .multilineTextAlignment(.leading)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                Image(systemName: "chevron.right").font(.caption).foregroundStyle(.secondary).accessibilityHidden(true)
                            }
                            .frame(minHeight: 44).contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }
}
