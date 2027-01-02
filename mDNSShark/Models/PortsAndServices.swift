// mDNSShark/Models/PortsAndServices.swift
import Foundation
import DeviceFingerprint

/// The literal lines of the device detail "Ports and Services" card.
struct PortsAndServices: Equatable {
    /// One port and protocol, or one advertised service type that came with no port.
    struct Row: Equatable, Identifiable {
        /// nil for a service advertised without a port.
        var port: Int?
        var transport: String
        /// The Bonjour service types advertised on this port, as received.
        var serviceTypes: [String] = []
        var isOpen = false
        var isRefused = false
        /// "No answer" or why it failed, for an advertised port that did not open.
        var failure: String?
        /// What an open port adds to its state: "3 ms" or "3 ms, TLS failed".
        var detail: String?

        var id: String { portText ?? serviceTypes.joined(separator: ",") }
        var portText: String? { port.map { "\($0)/\(transport)" } }

        /// Empty without a port, since there is no port to describe. A successful connect outweighs an earlier refusal.
        var stateText: String {
            guard port != nil else { return "" }
            var states: [String] = []
            if isOpen {
                states += ["Open Port", detail].compactMap { $0 }
            } else if isRefused {
                states.append("Closed Port (TCP RST)")
            } else if let failure { states.append(failure) }
            if !serviceTypes.isEmpty { states.append("Port Advertisement") }
            return states.joined(separator: ", ")
        }
    }

    static let ssdpLine = "SSDP Response"
    static let arpLine = "ARP reply"
    static let silentGatewayLine = "Default Gateway, no response"

    let rows: [Row]
    /// Lines shown below the rows.
    let notes: [String]

    /// True when the card has nothing at all to say.
    var isEmpty: Bool { rows.isEmpty && notes.isEmpty }

    init(device: DiscoveredDevice) {
        var ported: [String: Row] = [:]
        var portless: [String: Row] = [:]
        func update(_ port: Int, _ transport: String, _ change: (inout Row) -> Void) {
            var row = ported["\(port)/\(transport)"] ?? Row(port: port, transport: transport)
            change(&row)
            ported["\(port)/\(transport)"] = row
        }
        // Probe and sweep connects are TCP only, so they never mark a UDP advertisement.
        for port in Set(device.openPorts).union(device.sweepOpenPorts) { update(port, "tcp") { $0.isOpen = true } }
        for port in device.sweepRefusedPorts { update(port, "tcp") { $0.isRefused = true } }
        for service in device.bonjourServices {
            let type = service.serviceType
            let transport = type.hasSuffix("._udp") || type.hasSuffix("._udp.") ? "udp" : "tcp"
            if service.port > 0 {
                update(service.port, transport) { if !$0.serviceTypes.contains(type) { $0.serviceTypes.append(type) } }
            } else {
                portless[type] = Row(port: nil, transport: transport, serviceTypes: [type])
            }
        }
        let states = device.portStates
        func tlsText(_ port: Int) -> String? {
            device.facts.first { $0.appLabel == DeviceFact.tlsError && $0.port == port }.map { $0.value == PortScanner.silentTLS ? "TLS: no answer" : "TLS failed" }
        }
        for (key, row) in ported where row.transport == "tcp" {
            guard let port = row.port else { continue }
            if row.isOpen {
                let parts = [states.replyTimes[port].map(DiscoveredDevice.timeText), tlsText(port)].compactMap { $0 }
                ported[key]?.detail = parts.isEmpty ? nil : parts.joined(separator: ", ")
            }
            if states.refused.contains(port) { ported[key]?.isRefused = true }
            ported[key]?.failure = states.failed[port] ?? (states.timedOut.contains(port) ? "No answer" : nil)
        }
        let byPort = ported.values.sorted { ($0.port ?? 0, $0.transport) < ($1.port ?? 0, $1.transport) }.map { row in
            var sorted = row
            sorted.serviceTypes.sort()
            return sorted
        }
        rows = byPort + portless.sorted { $0.key < $1.key }.map(\.value)
        let answered = byPort.contains { $0.isOpen || $0.isRefused } || states.hasAnswer || !device.bonjourServices.isEmpty || device.heardSSDP
        // A port with its own row is not repeated below. One address can refuse a port that is silent on another.
        let shown = Set(byPort.filter { $0.transport == "tcp" }.compactMap(\.port))
        let closed = Set(states.refused).subtracting(shown)
        let failed = states.failed.filter { !shown.contains($0.key) && !closed.contains($0.key) }
        let silent = Set(states.timedOut).subtracting(shown).subtracting(closed).subtracting(failed.keys)
        func line(_ title: String, _ ports: [String]) -> [String] { ports.isEmpty ? [] : ["\(title): \(ports.joined(separator: ", "))"] }
        notes = line("Closed (TCP RST)", closed.sorted().map(String.init)) + line("No answer", silent.sorted().map(String.init))
            + line("Failed", failed.sorted { $0.key < $1.key }.map { "\($0.key) (\($0.value))" })
            + (device.heardSSDP ? [Self.ssdpLine] : []) + (device.answeredARP ? [Self.arpLine] : [])
            // The ".1" guess is not called the default gateway; only the one the system reports is.
            + (device.isAssumedGateway && device.isDefaultGateway == true && !answered ? [Self.silentGatewayLine] : [])
    }
}
