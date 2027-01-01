// mDNSShark/Devices/DeviceListExport.swift
import DeviceFingerprint
import Foundation

/// The device list as a user-started share: CSV for spreadsheets, JSON for tools, or plain text.
struct DeviceListExport: Equatable {
    static let fileKind = "devices"

    /// One received value under the group the device page shows it in.
    struct Detail: Encodable, Equatable {
        let group: String, label: String, value: String, cut: Bool
    }

    struct Service: Encodable, Equatable {
        let type: String, name: String, domain: String, port: Int?, txt: [String: String], interfaces: [String], notSeenSince: Date?

        init(_ service: BonjourService) {
            (type, name, domain, interfaces, notSeenSince) = (service.serviceType, service.serviceName, service.domain, service.interfaces, service.removedAt)
            port = service.port > 0 ? service.port : nil
            txt = service.txtRecords.merging(service.changedTXT.map { ("\($0) (browse)", $1) }) { first, _ in first }
        }
    }

    struct Certificate: Encodable, Equatable {
        let port: Int, certificate: TLSCertificateSummary
    }

    struct Entry: Encodable, Equatable {
        var shownName: String
        /// The network's own name; nil when the device gave none.
        var hostName: String?
        var isThisPhone = false
        var ipv4: [String] = []
        var ipv6: [String] = []
        var mac: String?
        var manufacturer: String?
        var type: String
        var inferredOS: String?
        var openPorts: [Int] = []
        /// What `openPorts` cannot say alone, such as "not probed"; empty when it is simply the list from this scan.
        var portsNote = ""
        var firstSeen: Date?
        var lastSeen: Date?
        var savedName: String?
        var notes = ""
        var networkNotes: [String] = []
        var otherMACs: [String] = []
        var closedPorts: [Int] = []
        /// Ports that never answered.
        var silentPorts: [Int] = []
        var services: [Service] = []
        var certificates: [Certificate] = []
        var details: [Detail] = []
    }

    var entries: [Entry]
    var network: String?
    var scannedAt: Date?
    /// True when the list was made while a scan was still running.
    var scanRunning = false

    static let csvHeader = "shown_name,host_name,ipv4,ipv6,mac,manufacturer,type,inferred_os,open_ports,ports_note,first_seen,last_seen,saved_name,notes,network_notes,other_macs,closed_ports,silent_ports,services,certificates,details"

    static let earlierScan = "from earlier scan"

    static func portsNote(open: [Int], coverage: ProbeCoverage, fromEarlierScan: Bool) -> String {
        switch coverage {
        case .refused: return "probing refused"
        case .pending: return open.isEmpty ? "not probed" : "not fully probed"
        case .probed: return [open.isEmpty ? "none open" : nil, fromEarlierScan ? earlierScan : nil].compactMap { $0 }.joined(separator: ", ")
        }
    }

    // MARK: formats

    func csv() -> String {
        let iso = ISO8601DateFormatter()
        func list(_ values: [String]) -> String { ExportFile.csvField(values.joined(separator: "; ")) }
        var out = Self.csvHeader + "\r\n"
        for e in entries {
            let cells: [String] = [
                ExportFile.csvField(e.shownName),
                ExportFile.csvField(e.hostName ?? ""),
                list(e.ipv4),
                list(e.ipv6),
                ExportFile.csvField(e.mac ?? ""),
                ExportFile.csvField(e.manufacturer ?? ""),
                ExportFile.csvField(e.type),
                ExportFile.csvField(e.inferredOS ?? ""),
                list(e.openPorts.map(String.init)),
                ExportFile.csvField(e.portsNote),
                e.firstSeen.map(iso.string) ?? "",
                e.lastSeen.map(iso.string) ?? "",
                ExportFile.csvField(e.savedName ?? ""),
                ExportFile.csvField(e.notes),
                list(e.networkNotes),
                list(e.otherMACs),
                list(e.closedPorts.map(String.init)),
                list(e.silentPorts.map(String.init)),
                list(e.services.map(Self.line)),
                list(e.certificates.map { "\($0.port), \(ReceivedDetails.lines($0.certificate).joined(separator: "; "))" }),
                list(e.details.map { "\($0.group), \($0.label): \($0.value)" })
            ]
            out += cells.joined(separator: ",") + "\r\n"
        }
        return out
    }

    private struct Document: Encodable {
        let network: String?
        let scannedAt: Date?
        let scanRunning: Bool
        let portsChecked: [Int]
        let devices: [Entry]
    }

    func json() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
        encoder.dateEncodingStrategy = .iso8601
        return try encoder.encode(Document(network: network, scannedAt: scannedAt, scanRunning: scanRunning,
                                           portsChecked: Self.portsChecked, devices: entries))
    }

    func text() -> String {
        let heading = ["mDNSShark device list", scannedAt?.formatted(date: .abbreviated, time: .shortened), network].compactMap { $0 }
        var lines = [heading.joined(separator: ", "), ""]
        lines += entries.map(Self.line)
        lines += ["", "Ports checked: \(Self.portsChecked.map(String.init).joined(separator: ", "))."]
        if entries.contains(where: { $0.portsNote.contains(Self.earlierScan) }) {
            lines.append("\"From earlier scan\" means this scan's probes did not finish, so the ports are from one of the last three scans.")
        }
        if scanRunning { lines.append("A scan was still running when this list was made.") }
        lines.append("The CSV and JSON files also hold what each device sent.")
        return lines.joined(separator: "\n")
    }

    /// The ports tried on every probed device; likely cameras get a few more.
    static let portsChecked = PortScanner.ports(cameraHint: false).sorted()

    private static func line(_ s: Service) -> String {
        let domain = s.domain == "local." ? "" : " in \(s.domain)", port = s.port.map { " port \($0)" } ?? ""
        let txt = s.txt.sorted { $0.key < $1.key }.map { "\($0.key): \($0.value)" }
        return "\(s.type) \(s.name)\(domain)\(port)" + (txt.isEmpty ? "" : ": " + txt.joined(separator: "; "))
    }

    private static func line(_ e: Entry) -> String {
        var name = e.isThisPhone ? "\(e.shownName) (this phone)" : e.shownName
        if e.savedName != nil, let host = e.hostName { name += " (network name: \(host))" }
        let addresses = (e.ipv4 + e.ipv6).filter { $0 != e.shownName }
        var ports = e.openPorts.isEmpty ? "" : "open " + e.openPorts.map(String.init).joined(separator: ", ")
        if !e.portsNote.isEmpty { ports += ports.isEmpty ? e.portsNote : " (\(e.portsNote))" }
        let mac = e.mac ?? (e.isThisPhone ? "MAC not readable by iOS" : "MAC unknown")
        let parts = [name] + addresses + [mac, e.manufacturer, e.type, e.inferredOS, ports].compactMap { $0 }
            + (e.notes.isEmpty ? [] : ["Notes: \(e.notes)"]) + e.networkNotes
        // One device per line, whatever a name or note holds.
        return parts.filter { !$0.isEmpty }.joined(separator: " · ").components(separatedBy: .newlines).joined(separator: " ")
    }
}

extension DeviceListExport.Entry {
    init(device: DiscoveredDevice, record: LANRecord?, isThisPhone: Bool, portsFromEarlierScan: Bool, ownCIDRs: [String]) {
        // The same union the detail screen shows: probe results and the sweep's own connection check.
        let open = Set(device.openPorts).union(device.sweepOpenPorts).sorted()
        let addresses = device.addresses.isEmpty ? [device.ipAddress] : device.addresses
        let enteredMAC = device.macAddress == nil && isThisPhone ? device.saved?.enteredMAC : nil
        self.init(shownName: device.shownName,
                  hostName: device.hostname == device.ipAddress ? nil : device.hostname,
                  isThisPhone: isThisPhone,
                  ipv4: addresses.filter { !$0.contains(":") },
                  ipv6: addresses.filter { $0.contains(":") },
                  mac: device.macAddress ?? enteredMAC,
                  manufacturer: device.manufacturer,
                  type: device.typeText ?? "",
                  inferredOS: device.displayInferredOS,
                  openPorts: open,
                  portsNote: DeviceListExport.portsNote(open: open, coverage: device.probeCoverage, fromEarlierScan: portsFromEarlierScan),
                  firstSeen: record?.firstSeen,
                  lastSeen: record?.lastSeen,
                  savedName: device.saved?.name,
                  notes: device.saved?.notes ?? "",
                  networkNotes: (isThisPhone ? ["This phone"] : []) + (enteredMAC == nil ? [] : ["MAC address entered by you"])
                      + (device.isOnLocalSubnet == true ? [] : device.networkNote(ownCIDRs: ownCIDRs)),
                  otherMACs: device.otherMACs.map(\.value),
                  closedPorts: device.sweepRefusedPorts.union(device.portStates.refused).subtracting(open).sorted(),
                  silentPorts: Set(device.portStates.timedOut).subtracting(open).sorted(),
                  services: device.bonjourServices.map(DeviceListExport.Service.init),
                  certificates: device.certificatesByPort.sorted { $0.key < $1.key }.map { .init(port: $0.key, certificate: $0.value) },
                  details: ReceivedDetails.groups(device.facts).flatMap { group in
                      (group.main + group.more).map { .init(group: group.title, label: $0.label, value: $0.value, cut: $0.isCut) }
                  })
    }
}
