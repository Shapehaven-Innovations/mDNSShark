// mDNSShark/Models/TopologyNode.swift
import Foundation
import CoreGraphics

/// The one device status every screen uses (header, Topology, Devices, legend). `pending` is a device whose probes have not settled yet,
/// `notChecked` one that got none because it has no private address.
/// Secure means no warning or critical finding about the device itself; informational and vendor-advisory findings never change it.
/// `accepted` is a device whose only warnings or critical findings were accepted: they are still there, so it is not secure.
enum SecurityStatus: Hashable, CaseIterable {
    case pending, notChecked, secure, accepted, warning, critical

    /// Findings alone never colour a device whose probes are still running.
    static func of(findings: [SecurityFinding], coverage: ProbeCoverage) -> SecurityStatus {
        guard coverage != .pending else { return .pending }
        switch findings.worstDeviceSeverity {
        case .critical: return .critical
        case .warning:  return .warning
        default:
            if findings.contains(where: { $0.acceptedAt != nil && $0.severity >= .warning && $0.source != .vendorAdvisory }) { return .accepted }
            return coverage == .probed ? .secure : .notChecked
        }
    }

    var label: String { accessibilityName.prefix(1).uppercased() + accessibilityName.dropFirst() }

    /// Spoken form for VoiceOver, since the UI otherwise conveys the status by border colour alone.
    var accessibilityName: String {
        switch self {
        case .pending:       return "pending"
        case .notChecked:    return "not checked"
        case .secure:        return "secure"
        case .accepted:      return "accepted"
        case .warning:       return "warning"
        case .critical:      return "critical"
        }
    }
}

struct TopologyNode: Identifiable {
    let id: UUID
    let device: DiscoveredDevice
    var position: CGPoint
    var securityStatus: SecurityStatus

    init(device: DiscoveredDevice, position: CGPoint = .zero) {
        self.id = device.id; self.device = device; self.position = position
        self.securityStatus = .of(findings: device.securityFindings, coverage: device.probeCoverage)
    }

    var displayName: String { device.listName }

    /// The name for the small label under a node. A long one first loses an ending many names share; the label cuts the rest to its width.
    static func mapLabel(_ name: String) -> String {
        guard name.count > 14 else { return name }
        return [" (by address)", ".local", ".local."].first(where: name.hasSuffix).map { String(name.dropLast($0.count)) } ?? name
    }

    /// Chip semantics: no chip shows every device, each chip shows its own status.
    static func matchesFilters(_ status: SecurityStatus, _ filters: Set<SecurityStatus>) -> Bool {
        filters.isEmpty || filters.contains(status)
    }

    /// VoiceOver text for the node: "<shown name>, <ip>, <status>[, vendor advisory][, on another network]".
    var accessibilityLabel: String {
        var text = "\(displayName), \(device.ipAddress), \(securityStatus.accessibilityName)"
        if device.securityFindings.hasVendorAdvisory { text += ", vendor advisory" }
        if device.isOnLocalSubnet == false { text += ", on another network" }
        return text
    }
}
