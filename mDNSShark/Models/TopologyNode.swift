// mDNSShark/Models/TopologyNode.swift
import Foundation
import CoreGraphics

/// The one device status every screen uses (header, Topology, Devices, legend). `pending` is a device whose probes have not settled yet,
/// `notChecked` one that got none because it has no private address.
/// Secure means no warning or critical finding about the device itself; informational and vendor-advisory findings never change it.
enum SecurityStatus: Hashable, CaseIterable {
    case pending, notChecked, secure, warning, critical

    /// Findings alone never colour a device whose probes are still running.
    static func of(findings: [SecurityFinding], coverage: ProbeCoverage) -> SecurityStatus {
        guard coverage != .pending else { return .pending }
        switch findings.worstDeviceSeverity {
        case .critical: return .critical
        case .warning:  return .warning
        default:        return coverage == .probed ? .secure : .notChecked
        }
    }

    var label: String { accessibilityName.prefix(1).uppercased() + accessibilityName.dropFirst() }

    /// Spoken form for VoiceOver, since the UI otherwise conveys the status by border colour alone.
    var accessibilityName: String {
        switch self {
        case .pending:       return "pending"
        case .notChecked:    return "not checked"
        case .secure:        return "secure"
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

    /// The name for the small label under a node: a long one is cut in the middle, because endings such as "-08" tell devices apart.
    static func mapLabel(_ name: String) -> String {
        let limit = 16
        guard name.count > limit else { return name }
        // Endings many names share say nothing, so they go before anything is cut.
        let base = [" (by address)", ".local", ".local."].first(where: name.hasSuffix).map { String(name.dropLast($0.count)) } ?? name
        if base.count <= limit { return base }
        if base.hasSuffix(" device") { return "\(base.prefix(8))… device" }
        return "\(base.prefix(6))…\(base.suffix(6))"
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
