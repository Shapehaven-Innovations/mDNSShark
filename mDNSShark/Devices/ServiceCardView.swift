// mDNSShark/Devices/ServiceCardView.swift
import SwiftUI

/// One advertisement that resolved to no device, plus the section that lists them under the device rows.
struct ServiceCardView: View {
    let service: DiscoveredService

    var body: some View {
        HStack {
            Image(systemName: service.isSSDP ? "dot.radiowaves.left.and.right" : "network")
                .font(.title2).foregroundColor(.secondary)
                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                .frame(width: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text(service.name).font(.body.weight(.semibold))
                Text(detail).font(.body).foregroundColor(.secondary)
                ForEach(service.notes, id: \.self) { Text(verbatim: $0).font(.body).foregroundColor(.secondary) }
                if !service.txtLines.isEmpty {
                    FoldRow {
                        ForEach(service.txtLines, id: \.self) { Text(verbatim: $0).font(.body).foregroundColor(.secondary).textSelection(.enabled) }
                    } label: {
                        Text("TXT records, \(service.txtRecords.count)").frame(minHeight: 44)
                    }
                }
            }
        }
    }

    private var detail: String {
        var parts = [service.typeLabel]
        if let port = service.port { parts.append("port \(port)") }
        if let host = service.hostName { parts.append(host) }
        return parts.joined(separator: " · ")
    }
}

/// For a `boxList`; the count is in the header because these are not in the device count.
struct UnattachedServicesSection: View {
    let services: [DiscoveredService]

    var body: some View {
        Text("Services without a resolved device  \(services.count)").font(.body.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: 44, alignment: .leading)
            .accessibilityAddTraits(.isHeader)
            .boxHeader()
        BoxRows(items: services) { ServiceCardView(service: $0).frame(maxWidth: .infinity, alignment: .leading) }
        Text("These are running on the network, but no address was found for them, so they are not counted as devices.").boxFooter()
    }
}
