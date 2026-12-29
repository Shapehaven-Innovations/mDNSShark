// mDNSShark/Devices/LANChangeRowView.swift
import SwiftUI
import DeviceFingerprint

/// What one change says. Ports, addresses and hashes are shown as recorded.
struct LANChangeRowModel: Equatable {
    let symbol: String
    let title: String
    let name: String
    let detail: String
    /// The full hashes of a changed certificate, for the history screen.
    let hashes: [String]

    /// `now` decides whether a last-seen time also needs its day.
    init(event: LANChangeEvent, maker: String? = nil, now: Date = Date()) {
        title = Self.title(event.kind)
        // A new device is often only an address, so its maker goes first unless the name already says it.
        let maker = event.kind == .firstSeen ? maker.flatMap(BLEDisplayName.shortCompany) : nil
        name = maker.map { event.name.localizedCaseInsensitiveContains($0) ? event.name : "\($0) · \(event.name)" } ?? event.name
        var hashes: [String] = []
        switch event.kind {
        case .firstSeen:
            symbol = "plus.circle.fill"
            detail = event.ip == event.name ? "" : event.ip ?? ""
        case .returned:
            symbol = "arrow.uturn.backward.circle.fill"
            detail = event.ip == event.name ? "" : event.ip ?? ""
        case .notSeen:
            symbol = "minus.circle.fill"
            detail = event.lastSeen.map {
                "Last seen " + $0.formatted(date: Calendar.current.isDate($0, inSameDayAs: now) ? .omitted : .abbreviated, time: .shortened)
            } ?? ""
        case .portsChanged:
            symbol = "arrow.triangle.2.circlepath"
            detail = [Self.ports(event.opened, "open"), Self.ports(event.closed, "closed")].compactMap { $0 }.joined(separator: " · ")
        case .certificateChanged:
            symbol = "lock.rotation"
            detail = [event.port.map { "Port \($0)" }, event.identityChanged == true ? "new name or issuer" : nil].compactMap { $0 }.joined(separator: " · ")
            hashes = [event.previousSHA256.map { "Was \($0)" }, event.currentSHA256.map { "Now \($0)" }].compactMap { $0 }
        }
        self.hashes = hashes
    }

    static func title(_ kind: LANChangeKind) -> String {
        switch kind {
        case .firstSeen: return "New device"
        case .returned: return "Returned"
        case .notSeen: return "Not seen this scan"
        case .portsChanged: return "Ports changed"
        case .certificateChanged: return "Certificate changed"
        }
    }

    private static func ports(_ ports: [Int]?, _ state: String) -> String? {
        guard let ports, !ports.isEmpty else { return nil }
        return ports.map(String.init).joined(separator: ", ") + " " + state
    }
}

struct LANChangeRowView: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    let event: LANChangeEvent
    var maker: String?
    var showsHashes = false

    private var tint: Color {
        switch event.kind {
        case .firstSeen: return AppColors.info
        case .returned: return AppColors.secure
        case .notSeen: return AppColors.pending
        case .portsChanged: return AppColors.warning
        case .certificateChanged: return event.identityChanged == true ? AppColors.warning : AppColors.info
        }
    }

    var body: some View {
        let model = LANChangeRowModel(event: event, maker: maker)
        let stacked = dynamicTypeSize.isAccessibilitySize
        AdaptiveRow(spacing: 12) {
            Image(systemName: model.symbol).font(.title3).foregroundStyle(tint)
                .frame(width: stacked ? nil : 28).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                if stacked {
                    texts(model)
                    detail(model)
                } else {
                    // The detail sits at the end of the row when all of it fits there, else under the name.
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 2) { texts(model) }.fixedSize()
                            Spacer(minLength: 0)
                            detail(model).fixedSize()
                        }
                        VStack(alignment: .leading, spacing: 2) {
                            texts(model)
                            detail(model)
                        }
                    }
                }
                if showsHashes {
                    ForEach(model.hashes, id: \.self) {
                        Text(verbatim: $0.wrappingWithoutHyphens(longerThan: 8)).font(.caption.monospaced()).foregroundStyle(.secondary)
                            .accessibilityLabel(Text(verbatim: $0))
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 2)
        .frame(minHeight: 44)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private func texts(_ model: LANChangeRowModel) -> some View {
        Text(model.title).font(.body)
        Text(verbatim: model.name).font(.footnote).foregroundStyle(.secondary)
    }

    @ViewBuilder private func detail(_ model: LANChangeRowModel) -> some View {
        if !model.detail.isEmpty { Text(verbatim: model.detail).font(.footnote).foregroundStyle(.secondary) }
    }
}

/// The device a change opens: the live one when it is on the list, else its saved record.
struct ChangedDeviceLink: Hashable {
    let recordID: UUID
    let liveRowID: UUID?
}

struct LANChangeLink: View {
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    @EnvironmentObject private var lanInventory: LANInventory
    let event: LANChangeEvent
    var showsHashes = false

    var body: some View {
        let device = scanVM.devices.first { lanInventory.bindings[$0.id] == .record(event.recordID) }
        let live = device?.id, record = lanInventory.records.first { $0.id == event.recordID }
        ZStack {
            LANChangeRowView(event: event, maker: device?.manufacturer ?? record?.lastObserved.manufacturer, showsHashes: showsHashes)
            if live != nil || record != nil {
                NavigationLink(value: ChangedDeviceLink(recordID: event.recordID, liveRowID: live)) { EmptyView() }.opacity(0)
            }
        }
    }
}

private struct ChangedDeviceView: View {
    @EnvironmentObject private var scanVM: NetworkScanViewModel
    let link: ChangedDeviceLink

    var body: some View {
        if let device = scanVM.devices.first(where: { $0.id == link.liveRowID }) {
            DeviceDetailView(device: device)
        } else {
            DeviceDetailView(savedRecordID: link.recordID)
        }
    }
}

extension View {
    /// Needed once in every navigation stack that shows change rows.
    func changedDeviceDestination(closedByPath: Bool = false) -> some View {
        navigationDestination(for: ChangedDeviceLink.self) { ChangedDeviceView(link: $0).environment(\.closedByPath, closedByPath) }
    }
}
