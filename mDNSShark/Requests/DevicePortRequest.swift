// mDNSShark/Requests/DevicePortRequest.swift
import Foundation

/// The request that "Send request" on a device's port opens with.
enum DevicePortRequest {
    private static let httpsPorts: Set<Int> = [443, 7443, 8443]
    private static let httpPorts: Set<Int> = [80, 5000, 8000, 8008, 8080, 8880, 9000]

    /// Nil unless the row is an open web port of a device on this network that the tester may send to.
    static func draft(for row: PortsAndServices.Row, device: DiscoveredDevice) -> RequestDraft? {
        guard let port = row.port, row.isOpen, row.transport == "tcp", !device.probeRefused, device.deviceType != .paymentTerminal,
              RequestTargetPolicy.hostClass(device.ipAddress) == .lanAddress, !device.ipAddress.contains("%") else { return nil }
        let types = row.serviceTypes.map { $0.hasSuffix(".") ? String($0.dropLast()) : $0 }
        let isHTTPS = httpsPorts.contains(port) || types.contains("_https._tcp") || device.certificatesByPort[port] != nil
        guard isHTTPS || httpPorts.contains(port) || types.contains("_http._tcp") || device.httpRedirectByPort[port] != nil else { return nil }
        let host = device.ipAddress.contains(":") ? "[\(device.ipAddress)]" : device.ipAddress
        let place = port == (isHTTPS ? 443 : 80) ? host : "\(host):\(port)"
        return RequestDraft(method: "GET", url: "\(isHTTPS ? "https" : "http")://\(place)/", origin: .device(ip: device.ipAddress, port: port))
    }
}
