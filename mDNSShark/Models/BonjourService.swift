// mDNSShark/Models/BonjourService.swift
import Foundation

/// What an advertisement said beside its name, type and port.
protocol BonjourReceived {
    var domain: String { get }
    var txtRecords: [String: String] { get }
    /// Browse values that differ from the resolved ones.
    var changedTXT: [String: String] { get }
    var interfaces: [String] { get }
    /// When it went away during the scan: the device withdrew it, or the phone lost the network.
    var removedAt: Date? { get }
}

extension BonjourReceived {
    /// The record by key, as received.
    var txtLines: [String] {
        txtRecords.sorted { $0.key < $1.key }.flatMap { key, value in ["\(key): \(value)"] + (changedTXT[key].map { ["\(key) (browse): \($0)"] } ?? []) }
    }

    var notes: [String] {
        [["local", "local.", "ssdp"].contains(domain) ? nil : "Domain \(domain)", interfaces.isEmpty ? nil : "Interface \(interfaces.joined(separator: ", "))",
         removedAt.map { "Not seen since \($0.formatted(date: .omitted, time: .shortened))" }].compactMap { $0 }
    }
}

/// An advertisement that has not resolved to a device (no IP, or only a host name no device matches). Shown as a service, never as a device.
struct DiscoveredService: Identifiable, Equatable, BonjourReceived {
    /// The same as `BonjourService.id`.
    let id: String
    let name: String
    /// Bonjour type ("_http._tcp") or "ssdp" for a UPnP advertisement.
    let serviceType: String
    let port: Int?
    /// Host name as advertised, when known.
    let hostName: String?
    let domain: String
    var txtRecords: [String: String] = [:], changedTXT: [String: String] = [:]
    var interfaces: [String] = []
    var removedAt: Date?

    var isSSDP: Bool { serviceType == "ssdp" }
    var typeLabel: String { isSSDP ? "SSDP / UPnP" : serviceType }
}

struct BonjourService: Identifiable, Equatable, BonjourReceived {
    /// "type|name|domain", deterministic so two merges of the same rows compare equal and SwiftUI does not redraw every publish.
    let id: String
    let serviceType: String
    let serviceName: String
    let port: Int
    let txtRecords: [String: String], changedTXT: [String: String]
    let interfaces: [String]
    let domain: String
    let removedAt: Date?

    init(serviceType: String, serviceName: String, port: Int, txtRecords: [String: String] = [:], changedTXT: [String: String] = [:],
         interfaces: [String] = [], domain: String = "local.", removedAt: Date? = nil) {
        self.id = Self.key(type: serviceType, name: serviceName, domain: domain)
        (self.changedTXT, self.interfaces, self.domain, self.removedAt) = (changedTXT, interfaces, domain, removedAt)
        self.serviceType = serviceType; self.serviceName = serviceName
        self.port = port; self.txtRecords = txtRecords
    }

    /// Unique per advertisement; a trailing dot on the type does not count.
    static func key(type: String, name: String, domain: String) -> String { "\(type.hasSuffix(".") ? String(type.dropLast()) : type)|\(name)|\(domain)" }
}
