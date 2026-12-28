// mDNSShark/Devices/DeviceListExport.swift
import Foundation

/// The device list as a user-started share: CSV for spreadsheets, JSON for tools, or plain text.
struct DeviceListExport: Equatable {
    static let fileKind = "devices"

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
    }

    var entries: [Entry]
    var network: String?
    var scannedAt: Date?
    /// True when the list was made while a scan was still running.
    var scanRunning = false

    static let csvHeader = "shown_name,host_name,ipv4,ipv6,mac,manufacturer,type,inferred_os,open_ports,ports_note,first_seen,last_seen,saved_name,notes,network_notes"

    static let earlierScan = "from earlier scan"

    static func portsNote(open: [Int], coverage: ProbeCoverage, fromEarlierScan: Bool) -> String {
        switch coverage {
        case .refused: return "probing refused"
        case .skipped, .otherNetwork, .pending: return open.isEmpty ? "not probed" : "not fully probed"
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
                list(e.networkNotes)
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
        return lines.joined(separator: "\n")
    }

    /// The ports tried on every probed device; likely cameras get a few more.
    static let portsChecked = PortScanner.ports(cameraHint: false).sorted()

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
                  type: device.shownType.label,
                  inferredOS: device.displayInferredOS,
                  openPorts: open,
                  portsNote: DeviceListExport.portsNote(open: open, coverage: device.probeCoverage, fromEarlierScan: portsFromEarlierScan),
                  firstSeen: record?.firstSeen,
                  lastSeen: record?.lastSeen,
                  savedName: device.saved?.name,
                  notes: device.saved?.notes ?? "",
                  networkNotes: (isThisPhone ? ["This phone"] : []) + (enteredMAC == nil ? [] : ["MAC address entered by you"])
                      + (device.isOnLocalSubnet == true ? [] : device.networkNote(ownCIDRs: ownCIDRs)))
    }
}
