// mDNSSharkTests/TopologyNodeStatusTests.swift
import Testing
import Foundation
@testable import mDNSShark

@Suite("Topology node colour follows the device's settled state")
struct TopologyNodeStatusTests {

    private func finding(for device: DiscoveredDevice, severity: Severity) -> SecurityFinding {
        SecurityFinding(deviceID: device.id, deviceName: device.hostname, deviceIcon: "questionmark.circle",
                        severity: severity, title: "t", description: "d", recommendation: "r", source: .portRule)
    }

    @Test("a device whose probes have not settled is pending even when findings exist")
    func pendingEvenWithFindings() {
        var device = DiscoveredDevice(hostname: "cam", ipAddress: "192.168.1.20", openPorts: [23])
        device.probesSettled = false
        device.securityFindings = [finding(for: device, severity: .critical)]

        #expect(TopologyNode(device: device).securityStatus == .pending)
    }

    @Test("a settled device with no findings is secure")
    func settledWithNoFindingsIsSecure() {
        var device = DiscoveredDevice(hostname: "mac", ipAddress: "192.168.1.10")
        device.probesSettled = true
        #expect(TopologyNode(device: device).securityStatus == .noFindings)
    }

    @Test("a settled device takes the colour of its worst finding")
    func settledTakesWorstFinding() {
        var device = DiscoveredDevice(hostname: "cam", ipAddress: "192.168.1.20", openPorts: [23])
        device.probesSettled = true
        device.securityFindings = [finding(for: device, severity: .informational), finding(for: device, severity: .critical)]
        #expect(TopologyNode(device: device).securityStatus == .critical)
    }

    @Test("no active chip shows every status, pending included")
    func noChipShowsEverything() {
        for status in SecurityStatus.allCases {
            #expect(TopologyNode.matchesFilters(status, []))
        }
    }

    @Test("the Pending chip is the only chip that shows pending devices")
    func pendingChipShowsPendingOnly() {
        #expect(TopologyNode.matchesFilters(.pending, [.pending]))
        #expect(TopologyNode.matchesFilters(.pending, [.pending, .critical]))
        #expect(!TopologyNode.matchesFilters(.pending, [.noFindings]))
        #expect(!TopologyNode.matchesFilters(.pending, [.noFindings, .warning, .critical]))
        #expect(!TopologyNode.matchesFilters(.noFindings, [.pending]))
    }

    @Test("each chip shows only its own status")
    func eachChipShowsOnlyItsOwnStatus() {
        #expect(TopologyNode.matchesFilters(.noFindings, [.noFindings]))
        #expect(TopologyNode.matchesFilters(.warning, [.warning]))
        #expect(!TopologyNode.matchesFilters(.warning, [.critical]))
        #expect(!TopologyNode.matchesFilters(.critical, [.noFindings, .warning]))
    }

    @Test("the node's VoiceOver label names the host, address and status")
    func accessibilityLabelNamesHostAndStatus() {
        var pending = DiscoveredDevice(hostname: "cam", ipAddress: "192.168.1.20", openPorts: [23])
        pending.probesSettled = false
        #expect(TopologyNode(device: pending).accessibilityLabel == "cam, 192.168.1.20, pending")

        var critical = pending
        critical.probesSettled = true
        critical.securityFindings = [finding(for: critical, severity: .critical)]
        #expect(TopologyNode(device: critical).accessibilityLabel == "cam, 192.168.1.20, critical")

        var secure = DiscoveredDevice(hostname: "mac", ipAddress: "192.168.1.10")
        secure.probesSettled = true
        #expect(TopologyNode(device: secure).accessibilityLabel == "mac, 192.168.1.10, no findings")
    }

    @Test("a vendor advisory is spoken because its badge is otherwise only an icon")
    func accessibilityLabelMentionsVendorAdvisory() {
        var device = DiscoveredDevice(hostname: "tv", ipAddress: "192.168.1.30")
        device.probesSettled = true
        device.securityFindings = [SecurityFinding(deviceID: device.id, deviceName: "tv", deviceIcon: "tv", severity: .informational,
                                                   title: "t", description: "d", recommendation: "r", source: .vendorAdvisory)]
        // A vendor advisory is about the maker, so whatever its severity it only makes the device informational.
        #expect(TopologyNode(device: device).accessibilityLabel == "tv, 192.168.1.30, informational, vendor advisory")
    }

    @Test("off-network is spoken last")
    func offNetworkIsSpokenLast() {
        var device = DiscoveredDevice(hostname: "mac", ipAddress: "10.0.0.5")
        device.probesSettled = true
        device.isOnLocalSubnet = false
        let label = TopologyNode(device: device).accessibilityLabel
        #expect(label.hasPrefix("mac, 10.0.0.5, "))
        #expect(label.hasSuffix(", on another network"))
    }

    @Test("the services node label counts services without a device")
    func servicesNodeLabel() {
        #expect(ServicesGroupNodeView.accessibilityLabel(count: 1) == "1 service without a device")
        #expect(ServicesGroupNodeView.accessibilityLabel(count: 3) == "3 services without a device")
    }

    @Test("the one status rule: unsettled is pending, worst device finding wins, info and vendor findings are informational")
    func statusRule() {
        let id = UUID()
        func f(_ severity: Severity, vendor: Bool = false) -> SecurityFinding {
            SecurityFinding(deviceID: id, deviceName: "d", deviceIcon: "tv", severity: severity, title: "t", description: "d",
                            recommendation: "r", source: vendor ? .vendorAdvisory : .portRule)
        }
        #expect(SecurityStatus.of(findings: [f(.critical)], coverage: .pending) == .pending)
        #expect(SecurityStatus.of(findings: [], coverage: .probed) == .noFindings)
        #expect(SecurityStatus.of(findings: [f(.informational)], coverage: .probed) == .informational)
        #expect(SecurityStatus.of(findings: [f(.warning, vendor: true)], coverage: .probed) == .informational)
        #expect(SecurityStatus.of(findings: [f(.warning), f(.informational)], coverage: .probed) == .warning)
        #expect(SecurityStatus.of(findings: [f(.warning), f(.critical)], coverage: .probed) == .critical)
    }

    @Test("a device whose warnings were all accepted is accepted, not secure")
    func acceptedStatus() {
        func f(_ severity: Severity, accepted: Bool, source: FindingSource = .portRule) -> SecurityFinding {
            var finding = SecurityFinding(deviceID: UUID(), deviceName: "d", deviceIcon: "tv", severity: severity, title: "t", description: "d",
                                          recommendation: "r", source: source)
            finding.acceptedAt = accepted ? Date() : nil
            return finding
        }
        #expect(SecurityStatus.of(findings: [f(.warning, accepted: true)], coverage: .probed) == .accepted)
        #expect(SecurityStatus.of(findings: [f(.critical, accepted: true), f(.informational, accepted: false)], coverage: .probed) == .accepted)
        #expect(SecurityStatus.of(findings: [f(.critical, accepted: true), f(.warning, accepted: false)], coverage: .probed) == .warning)
        #expect(SecurityStatus.of(findings: [f(.informational, accepted: true)], coverage: .probed) == .informational)
        #expect(SecurityStatus.of(findings: [f(.warning, accepted: true)], coverage: .pending) == .pending)
        #expect(!TopologyView.visibleStatuses(present: [.noFindings], active: []).contains(.accepted))
        #expect(TopologyView.visibleStatuses(present: [.accepted], active: []).contains(.accepted))
    }

    @Test("a device that got no probes is never secure, and a finding still shows")
    func notChecked() {
        let id = UUID()
        let warning = SecurityFinding(deviceID: id, deviceName: "d", deviceIcon: "tv", severity: .warning, title: "t", description: "d",
                                      recommendation: "r", source: .portRule)
        #expect(SecurityStatus.of(findings: [], coverage: .refused) == .notChecked)
        #expect(SecurityStatus.of(findings: [warning], coverage: .refused) == .warning)
        #expect(SecurityStatus.notChecked.label == "Not checked")
    }

    @Test("every status has a spoken name")
    func everyStatusHasASpokenName() {
        #expect(SecurityStatus.pending.accessibilityName == "pending")
        #expect(SecurityStatus.critical.accessibilityName == "critical")
    }
}
