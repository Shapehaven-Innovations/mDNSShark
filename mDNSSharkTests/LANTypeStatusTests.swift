// mDNSSharkTests/LANTypeStatusTests.swift
import Testing
import Foundation
import WidgetSnapshot
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("LAN type override, status, order and surfaces")
struct LANTypeStatusTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    private func record(name: String? = nil, type: DeviceType? = nil, known: Bool? = nil, notes: String = "") -> LANRecord {
        LANRecord(userName: name, notes: notes, typeOverride: type?.rawValue, known: known, firstSeen: t0, lastSeen: t0)
    }

    private func device(_ host: String, _ ip: String, saved: LANRecord? = nil, services: [BonjourService] = []) -> DiscoveredDevice {
        var d = DiscoveredDevice(hostname: host, ipAddress: ip, bonjourServices: services)
        d.saved = saved.map(LANSaved.init(record:))
        return d
    }

    private var cameraServices: [BonjourService] {
        [BonjourService(serviceType: "_rtsp._tcp", serviceName: "cam", port: 554)]
    }

    // MARK: type

    @Test func overrideChangesChipAndIcon() {
        let d = device("box", "192.168.1.40", saved: record(type: .printer))
        #expect(d.deviceType == .unknown)
        #expect(d.shownType == .printer)
        #expect(d.shownIcon == DeviceType.printer.symbol)
        // A chosen icon still wins over the type's icon.
        var withIcon = record(type: .printer)
        withIcon.icon = "tv"
        #expect(device("box", "192.168.1.40", saved: withIcon).shownIcon == "tv")
        // No override follows the scan.
        let plain = device("box", "192.168.1.41", saved: record(name: "Box"))
        #expect(plain.shownType == plain.deviceType)
        #expect(plain.shownIcon == plain.deviceIcon)
    }

    @Test func overrideDoesNotChangeProbing() {
        let d = device("cam.local", "192.168.1.50", saved: record(type: .printer), services: cameraServices)
        #expect(d.deviceType == .camera)
        #expect(d.shownType == .printer)
        let vm = NetworkScanViewModel(ownAddresses: { .init(primary: [], all: []) }, probe: { _, _ in }, arpLookup: { _ in .hidden })
        vm.devices = [d]
        #expect(vm.cameraHint(forProbeIP: "192.168.1.50", arpMAC: nil))
        // The gateway rule reads the detected address, not the shown type.
        var gw = device("router", "192.168.1.1", saved: record(type: .printer))
        gw.isDefaultGateway = true
        #expect(gw.deviceType == .router && gw.isGateway)
    }

    @Test func detectedTypeStoresNoOverride() {
        #expect(LANRecordEditor.typeOverride(choosing: .camera, detected: .camera) == nil)
        let inv = LANInventory(store: LANInventoryStore(fileURL: FileManager.default.temporaryDirectory
            .appendingPathComponent("lan-ts-\(UUID().uuidString)/devices.json")), debounce: .seconds(60), defaults: .isolated())
        let o = LANObservation(rowID: UUID(), name: nil, ip: "192.168.1.30", ipv4s: ["192.168.1.30"], hostNames: ["tv.local"],
                               settled: true, answered: true, seenAt: t0)
        let input = LANScanInput(observations: [o], network: LANNetwork(subnet: "192.168.1.0/24"), macsHidden: false)
        // Choosing printer then going back to the detected type clears the override.
        inv.save(LANEdit(name: "TV", typeOverride: "printer"), forRow: o.rowID, input: input)
        #expect(inv.records.first?.typeOverride == "printer")
        let back = LANRecordEditor.typeOverride(choosing: .unknown, detected: .unknown)
        inv.save(LANEdit(name: "TV", typeOverride: back), forRow: o.rowID, input: input)
        #expect(inv.records.first?.typeOverride == nil)
    }

    @Test func changedTypeStoresOverride() {
        #expect(LANRecordEditor.typeOverride(choosing: .printer, detected: .camera) == "printer")
        #expect(LANRecordEditor.chosenType(override: "printer", detected: .camera) == .printer)
        #expect(LANRecordEditor.chosenType(override: nil, detected: .camera) == .camera)
    }

    @Test func storedOverrideEqualToDetectedIsClearedInDraft() {
        // The detected type of a bare row is unknown, so an override of unknown is redundant.
        let d = device("box", "192.168.1.40", saved: record(type: .unknown))
        #expect(LANRecordEditor.draft(for: d).typeOverride == nil)
        let other = device("box", "192.168.1.41", saved: record(type: .printer))
        #expect(LANRecordEditor.draft(for: other).typeOverride == "printer")
    }

    @Test func unknownIsOfferedOnlyWhenDetected() {
        #expect(!LANRecordEditor.typeChoices(detected: .tv, override: nil).contains(.unknown))
        #expect(LANRecordEditor.typeChoices(detected: .unknown, override: nil).contains(.unknown))
        #expect(LANRecordEditor.typeChoices(detected: .unknown, override: "printer").contains(.printer))
    }

    // MARK: status

    @Test func unsetKnownShowsNoBadge() {
        #expect(!device("a", "192.168.1.2", saved: record(name: "A")).isMarkedUnrecognized)
        #expect(!device("a", "192.168.1.2", saved: record(known: true)).isMarkedUnrecognized)
        #expect(!device("a", "192.168.1.2").isMarkedUnrecognized)
        #expect(device("a", "192.168.1.2", saved: record(known: false)).isMarkedUnrecognized)
    }

    // MARK: order

    /// raw: untouched, mine: named, bad: Unrecognized, known: Known; deliberately out of address order.
    private var rows: [DiscoveredDevice] {
        [device("raw1", "192.168.1.2"),
         device("mine", "192.168.1.3", saved: record(name: "Den TV")),
         device("bad", "192.168.1.4", saved: record(known: false)),
         device("raw2", "192.168.1.5"),
         device("known", "192.168.1.6", saved: record(known: true))]
    }

    private func names(_ order: LANViewOrder, _ input: [DiscoveredDevice]? = nil) -> [String] {
        DevicesListPlan.lanSorted(input ?? rows, order: order).map(\.hostname)
    }

    @Test func unrecognizedFirstOrder() {
        #expect(names(.unrecognizedFirst) == ["bad", "raw1", "raw2", "mine", "known"])
    }

    @Test func savedFirstOrder() {
        #expect(names(.savedFirst) == ["mine", "known", "bad", "raw1", "raw2"])
    }

    @Test func ipOrderMatchesToday() {
        #expect(names(.ipAddress) == rows.map(\.hostname))
    }

    @Test func unreviewedDefaultOrderEqualsToday() {
        let untouched = [device("c", "192.168.1.9"), device("a", "192.168.1.2"), device("b", "192.168.1.5")]
        #expect(names(.default, untouched) == ["c", "a", "b"])
        let plan = DevicesListPlan.make(filter: .lan, devices: untouched, peripherals: [], saved: [], now: t0)
        #expect(plan.sections.first?.rows == untouched.map(DevicesListPlan.Row.lan))
    }

    @Test func changingTheViewOrderChangesThePlan() {
        func ids(_ order: LANViewOrder) -> [String] {
            DevicesListPlan.make(filter: .lan, devices: rows, peripherals: [], saved: [], now: t0, lanOrder: order)
                .sections.flatMap(\.rows).compactMap { if case .lan(let d) = $0 { return d.hostname } else { return nil } }
        }
        #expect(ids(.unrecognizedFirst) != ids(.savedFirst))
        #expect(ids(.savedFirst) != ids(.ipAddress))
        #expect(ids(.unrecognizedFirst).first == "bad")
        #expect(ids(.savedFirst).first == "mine")
    }

    // MARK: surfaces

    @Test func topologyNodeUsesSavedName() {
        let d = device("raw-host", "192.168.1.60", saved: record(name: "Den TV"))
        let node = TopologyNode(device: d)
        #expect(node.displayName == "Den TV")
        #expect(node.accessibilityLabel.hasPrefix("Den TV, 192.168.1.60"))
        #expect(d.hostname == "raw-host")
    }

    @Test func pickerSearchMatchesBothNames() {
        let d = device("raw-host", "192.168.1.60", saved: record(name: "Den TV"))
        let other = device("other", "192.168.1.61")
        #expect(DevicePickerSheet.search([d, other], query: "den").map(\.ipAddress) == ["192.168.1.60"])
        #expect(DevicePickerSheet.search([d, other], query: "RAW-host").map(\.ipAddress) == ["192.168.1.60"])
        #expect(DevicePickerSheet.search([d, other], query: "192.168.1.61").map(\.ipAddress) == ["192.168.1.61"])
        #expect(DevicePickerSheet.search([d, other], query: "").count == 2)
    }

    private func securityVM() -> SecurityViewModel {
        SecurityViewModel(threatDatabase: ThreatDatabase(bundledKEVData: Fixture.bundledKEVJSON, nistMapData: Fixture.nistMapJSON,
                                                         cacheStore: MockThreatCacheStore(), fetchFeed: { throw StubError() }),
                          isTunnelActive: { false })
    }

    @Test func findingsRenameKeepsFindingID() {
        let vm = securityVM()
        var d = device("tv.local", "192.168.1.60")
        d.openPorts = [23]
        vm.assess(devices: [d])
        let before = vm.findings.first { $0.title == "Telnet Exposed" }
        #expect(before?.deviceName == "tv.local · 192.168.1.60")
        d.saved = LANSaved(record: record(name: "Den TV", type: .tv))
        vm.assess(devices: [d])
        let after = vm.findings.first { $0.title == "Telnet Exposed" }
        #expect(after?.id == before?.id)
        #expect(after?.deviceName == "Den TV · 192.168.1.60")
        #expect(after?.deviceIcon == DeviceType.tv.symbol)
        #expect(after?.deviceID == d.id)
    }

    @Test func namelessDeviceShowsItsAddressOnce() {
        let vm = securityVM()
        var a = device("192.168.1.1", "192.168.1.1"), b = device("192.168.1.2", "192.168.1.2")
        a.openPorts = [23]
        b.openPorts = [23]
        vm.assess(devices: [a, b])
        #expect(vm.findingsByDevice.map(\.deviceName) == ["192.168.1.1", "192.168.1.2"])
        #expect(vm.exportText.contains("[192.168.1.1]"))
        #expect(!vm.exportText.contains("192.168.1.1 · 192.168.1.1"))
    }

    @Test func reportShowsCustomAndRawName() {
        let vm = securityVM()
        var d = device("tv.local", "192.168.1.60", saved: record(name: "Den TV"))
        d.openPorts = [23]
        vm.assess(devices: [d])
        #expect(vm.exportText.contains("[Den TV · 192.168.1.60 (network name: tv.local)]"))
        var plain = device("lamp.local", "192.168.1.61")
        plain.openPorts = [23]
        vm.assess(devices: [plain])
        #expect(vm.exportText.contains("[lamp.local · 192.168.1.61]"))
        var byAddress = device("192.168.1.62", "192.168.1.62", saved: record(name: "Plug"))
        byAddress.openPorts = [23]
        vm.assess(devices: [byAddress])
        #expect(vm.exportText.contains("[Plug (by address) · 192.168.1.62]") || vm.exportText.contains("[Plug · 192.168.1.62]"))
        #expect(!vm.exportText.contains("network name: 192.168.1.62"))
    }

    @Test func widgetUsesCustomNameAndOverride() {
        let d = device("raw-host", "192.168.1.60", saved: record(name: "Den TV", type: .printer))
        let input = WidgetSnapshotWriter.Input(devices: [d], status: { _ in .noFindings }, ownAddressKeys: [], subnet: nil)
        let snap = WidgetSnapshotWriter.makeSnapshot(input: input, previous: nil, seen: [:], now: t0, newScan: true).snapshot
        let brief = snap.topology.first
        #expect(brief?.name == "Den TV")
        #expect(brief?.typeLabel == "Printer")
        #expect(brief?.symbol == DeviceType.printer.symbol)
        #expect(snap.typeCounts["Printer"] == 1)
    }
}
