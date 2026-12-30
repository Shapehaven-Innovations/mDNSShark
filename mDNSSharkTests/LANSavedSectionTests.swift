// mDNSSharkTests/LANSavedSectionTests.swift
import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("LAN saved section")
struct LANSavedSectionTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let home = LANNetwork(subnet: "192.168.1.0/24")
    private let away = LANNetwork(subnet: "10.9.0.0/24")

    private func inventory() -> LANInventory {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("lan-saved-\(UUID().uuidString)/devices.json")
        guard let defaults = UserDefaults(suiteName: "lan-saved-tests") else { preconditionFailure("no test defaults") }
        // Its own defaults, so the app's map pins on this device are never touched.
        return LANInventory(store: LANInventoryStore(fileURL: url), debounce: .seconds(60),
                            defaults: defaults)
    }

    private func obs(_ ip: String, host: String, own: Bool = false, at: Date? = nil) -> LANObservation {
        LANObservation(rowID: UUID(), name: host, ip: ip, ipv4s: [ip], hostNames: [host],
                       settled: true, answered: true, seenAt: at ?? t0, isOwnPhone: own)
    }

    private func scan(_ inv: LANInventory, _ network: LANNetwork?, _ rows: LANObservation...) {
        inv.scanDidFinish(LANScanInput(observations: rows, network: network, macsHidden: false))
    }

    private func offline(_ inv: LANInventory, live: [LANObservation], scanning: Bool = false) -> [LANRecord] {
        inv.offlineRecords(liveRowIDs: live.map(\.rowID), isScanning: scanning)
    }

    private func host(_ record: LANRecord) -> String? { record.lastObserved.name }

    @Test func savedSectionExcludesLiveRecords() {
        let inv = inventory()
        scan(inv, home, obs("192.168.1.10", host: "a.local"), obs("192.168.1.11", host: "b.local"))
        let a = obs("192.168.1.10", host: "a.local")
        scan(inv, home, a)
        #expect(offline(inv, live: [a]).map(host) == ["b.local"])
    }

    @Test func savedOnlyListIsNotEmptyState() {
        let record = LANRecord(firstSeen: t0, lastSeen: t0, lastObserved: LANLastObserved(name: "b.local"))
        let plan = DevicesListPlan.make(filter: .lan, devices: [], peripherals: [], saved: [], now: t0, savedLAN: [record])
        #expect(!plan.isEmpty)
        #expect(plan.sections.map(\.title) == [DevicesListPlan.notSeenTitle])
        let empty = DevicesListPlan.make(filter: .lan, devices: [], peripherals: [], saved: [], now: t0)
        #expect(empty.isEmpty)
    }

    @Test func savedSectionIsLastAfterLiveRows() {
        let record = LANRecord(firstSeen: t0, lastSeen: t0)
        let live = DiscoveredDevice(hostname: "a.local", ipAddress: "192.168.1.10")
        let plan = DevicesListPlan.make(filter: .lan, devices: [live], peripherals: [], saved: [], now: t0, savedLAN: [record])
        #expect(plan.sections.map(\.title) == [DevicesListPlan.onlineTitle, DevicesListPlan.notSeenTitle])
    }

    @Test func lastSeenNamesTheDay() {
        let calendar = Calendar.current, noon = calendar.startOfDay(for: t0).addingTimeInterval(12 * 3600)
        #expect(LANSavedRowView.lastSeenText(noon, now: noon.addingTimeInterval(3600)).hasPrefix("Last seen today, "))
        #expect(LANSavedRowView.lastSeenText(noon.addingTimeInterval(-86_400), now: noon).hasPrefix("Last seen yesterday, "))
        let old = LANSavedRowView.lastSeenText(noon.addingTimeInterval(-5 * 86_400), now: noon)
        #expect(!old.contains("today") && !old.contains("yesterday"))
    }

    @Test func onlyDevicesOfTheNewestScanAreNew() {
        let inv = inventory()
        scan(inv, home, obs("192.168.1.10", host: "a.local"))
        #expect(inv.newRowIDs.isEmpty)
        let later = t0.addingTimeInterval(600), b = obs("192.168.1.11", host: "b.local", at: later)
        scan(inv, home, obs("192.168.1.10", host: "a.local", at: later), b)
        #expect(inv.newRowIDs == [b.rowID])
    }

    @Test func otherNetworkRecordsHaveTheirOwnGroupAtTheEnd() {
        let inv = inventory()
        scan(inv, away, obs("10.9.0.6", host: "y.local"))
        scan(inv, home, obs("192.168.1.11", host: "b.local"))
        let x = obs("10.9.0.5", host: "x.local")
        scan(inv, away, x)
        let shown = offline(inv, live: [x])
        let tagged = inv.otherNetworkIDs(among: shown, cidr: away.subnet)
        #expect(shown.filter { tagged.contains($0.id) }.map(host) == ["b.local"])
        #expect(shown.first { tagged.contains($0.id) }?.subnetsText == "192.168.1.0/24")
        let plan = DevicesListPlan.make(filter: .lan, devices: [], peripherals: [], saved: [], now: t0, savedLAN: shown, otherNetwork: tagged)
        let rows = plan.sections.map { section in
            section.title + ": " + section.rows.compactMap { row in
                if case .savedLAN(let record, _, _) = row { host(record) } else { nil }
            }.joined(separator: " ")
        }
        #expect(rows == ["Not seen: y.local", "Other networks: b.local"])
        // The phone moved without a finished scan: the tags follow its address range, and an unknown range tags nothing.
        #expect(inv.otherNetworkIDs(among: shown, cidr: home.subnet).count == 1)
        #expect(inv.otherNetworkIDs(among: shown, cidr: "Unknown").isEmpty)
    }

    @Test func twoRoutersWithOneNameStayApart() {
        let mac = { (value: String, net: LANNetwork) in LANIdentifier(kind: .mac, value: value, network: net) }
        let a = LANRecord(firstSeen: t0, lastSeen: t0, identifiers: [mac("3c:a6:2f:00:00:01", home)])
        let b = LANRecord(firstSeen: t0, lastSeen: t0, identifiers: [mac("3c:a6:2f:00:00:02", away)])
        #expect(!LANMatcher.mayBeSame(a, b))
        #expect(LANMatcher.mayBeSame(a, LANRecord(firstSeen: t0, lastSeen: t0)))
    }

    @Test func aDeviceThatMovedNetworksIsNotCalledAbsent() {
        let inv = inventory()
        scan(inv, home, obs("192.168.1.11", host: "den-mac.local"), obs("192.168.1.12", host: "android.local"))
        let laptop = obs("10.9.0.5", host: "den-mac.local"), android = obs("10.9.0.6", host: "android.local")
        scan(inv, away, laptop, android)
        let shown = offline(inv, live: [laptop, android])
        #expect(shown.count == 2)
        let maybe = inv.possiblyLiveRecordIDs(liveRowIDs: [laptop.rowID, android.rowID])
        #expect(shown.filter { maybe.contains($0.id) }.map(host) == ["den-mac.local"])
    }

    @Test func otherNetworkEditedIsShown() {
        let inv = inventory()
        let b = obs("192.168.1.11", host: "b.local")
        scan(inv, home, b)
        inv.save(LANEdit(name: "Den TV"), forRow: b.rowID, input: LANScanInput(observations: [b], network: home, macsHidden: false))
        let x = obs("10.9.0.5", host: "x.local")
        scan(inv, away, x)
        #expect(offline(inv, live: [x]).map(\.userName) == ["Den TV"])
    }

    @Test func noCurrentNetworkShowsAll() {
        let inv = inventory()
        scan(inv, away, obs("10.9.0.5", host: "x.local"))
        scan(inv, home, obs("192.168.1.11", host: "b.local"))
        let known = offline(inv, live: [])
        #expect(known.count == 2)
        #expect(inv.otherNetworkIDs(among: known, cidr: home.subnet).count == 1)
        scan(inv, nil)
        #expect(offline(inv, live: []).count == 2)
    }

    @Test func noNetworkWithLiveRowShowsNothing() {
        let inv = inventory()
        scan(inv, home, obs("192.168.1.11", host: "b.local"))
        let x = obs("10.9.0.5", host: "x.local")
        scan(inv, nil, x)
        #expect(offline(inv, live: [x]).isEmpty)
    }

    @Test func ownPhoneFlagIsNotStickyOnAddressEntries() {
        let net = LANNetwork(subnet: "192.168.1.0/24")
        let entry = LANRecord(firstSeen: t0, lastSeen: t0,
                              identifiers: [LANIdentifier(kind: .ip, value: "192.168.1.5", network: net)], ownPhone: true)
        let o = LANObservation(ip: "192.168.1.5", ipv4s: ["192.168.1.5"], seenAt: t0)
        let result = LANMatcher.reconcile([o], records: [entry], network: net)
        #expect(result.records.first { $0.id == entry.id }?.ownPhone != true)
    }

    @Test func heldRecordIsListedAsSaved() {
        let inv = inventory()
        scan(inv, home, obs("192.168.1.10", host: "a.local"))
        let anon = LANObservation(rowID: UUID(), ip: "192.168.1.10", ipv4s: ["192.168.1.10"], seenAt: t0)
        scan(inv, home, anon)
        #expect(inv.bindings[anon.rowID] != nil)
        #expect(offline(inv, live: [anon]).map(host) == ["a.local"])
        #expect(inv.possiblyLiveRecordIDs(liveRowIDs: [anon.rowID]) == Set(inv.records.map(\.id)))
    }

    @Test func ambiguousCandidatesStayListedAndFlagged() {
        let inv = inventory()
        scan(inv, home, obs("192.168.1.10", host: "a.local"), obs("192.168.1.11", host: "b.local"))
        let both = LANObservation(rowID: UUID(), ip: "192.168.1.20", ipv4s: ["192.168.1.20"],
                                  hostNames: ["a.local", "b.local"], seenAt: t0)
        let result = LANMatcher.reconcile([both], records: inv.records, network: home)
        #expect(result.bindings[both.rowID] == .ambiguous)
        #expect(Set(result.ambiguousCandidates[both.rowID] ?? []) == Set(inv.records.map(\.id)))
        scan(inv, home, both)
        #expect(offline(inv, live: [both]).count == 2)
        #expect(inv.possiblyLiveRecordIDs(liveRowIDs: [both.rowID]) == Set(inv.records.map(\.id)))
        let gone = inv.records[0].id
        inv.forget(recordID: gone)
        #expect(!inv.possiblyLiveRecordIDs(liveRowIDs: [both.rowID]).contains(gone))
    }

    @Test func ownPhoneNotListedAsSaved() {
        let inv = inventory()
        scan(inv, home, obs("192.168.1.2", host: "phone.local", own: true), obs("192.168.1.11", host: "b.local"))
        #expect(inv.records.count == 2)
        // Same network, phone row missing from this scan: still not offline.
        let x = obs("192.168.1.30", host: "x.local")
        scan(inv, home, x)
        #expect(offline(inv, live: [x]).map(host) == ["b.local"])
    }

    @Test func notShownWhileScanningOrBeforeFirstPass() {
        let inv = inventory()
        #expect(!inv.hasDecidedBindings)
        #expect(offline(inv, live: []).isEmpty)
        scan(inv, home, obs("192.168.1.11", host: "b.local"))
        #expect(offline(inv, live: [], scanning: true).isEmpty)
        // A live row the last pass has not decided yet also hides the section.
        #expect(inv.offlineRecords(liveRowIDs: [UUID()], isScanning: false).isEmpty)
        #expect(offline(inv, live: []).count == 1)
    }

    @Test func resetRemovesOfflineRecord() {
        let inv = inventory()
        scan(inv, home, obs("192.168.1.11", host: "b.local"))
        let id = inv.records[0].id
        if case .failure = inv.save(LANEdit(name: "Desk"), forRecord: id) { Issue.record("save failed") }
        #expect(inv.records[0].userName == "Desk")
        inv.forget(recordID: id)
        #expect(offline(inv, live: []).isEmpty)
    }

    @Test func deletedLiveDeviceStaysAwayUntilTheNextScan() {
        let inv = inventory()
        let vm = NetworkScanViewModel(ownAddresses: { ["192.168.1.2"] }, probe: { _, _ in })
        inv.connect(to: vm, requiresGrant: { false })
        let raw = ["192.168.1.10", "192.168.1.11"].map { ip in
            let row = NetworkScanner.Device(serviceName: ip, serviceDomain: "local", serviceType: "tcp")
            row.resolvedIPAddress = ip
            return row
        }
        vm.apply(raw: raw)
        #expect(vm.devices.map(\.ipAddress) == ["192.168.1.10", "192.168.1.11"])
        let gone = vm.devices[0].id, kept = vm.devices[1].id
        let rows = vm.devices.map { LANObservation(rowID: $0.id, name: nil, ip: $0.ipAddress, ipv4s: [$0.ipAddress], settled: true, answered: true, seenAt: t0) }
        inv.scanDidFinish(LANScanInput(observations: rows, network: home, macsHidden: false))
        inv.save(LANEdit(name: "Desk"), forRow: gone, input: LANScanInput(observations: rows, network: home, macsHidden: false))
        inv.save(LANEdit(name: "Lamp"), forRow: kept, input: LANScanInput(observations: rows, network: home, macsHidden: false))
        #expect(inv.records.compactMap(\.userName).sorted() == ["Desk", "Lamp"])

        #expect(inv.deleteDevice(rowID: gone))
        #expect(vm.devices.map(\.id) == [kept])
        #expect(inv.records.map(\.userName) == ["Lamp"])
        // A late answer in the same scan brings back neither the row nor its record.
        vm.apply(raw: raw)
        inv.scanDidFinish(LANScanInput(observations: rows, network: home, macsHidden: false))
        #expect(vm.devices.map(\.id) == [kept])
        #expect(inv.records.map(\.userName) == ["Lamp"])

        vm.resetForNewScan()
        #expect(vm.devices.map(\.id) == [kept])
        vm.apply(raw: raw)
        #expect(vm.devices.map(\.ipAddress) == ["192.168.1.10", "192.168.1.11"])
        #expect(vm.devices.first?.saved?.name == nil)
    }

    @Test func aDeviceWithNoRecordCanBeDeleted() {
        let inv = inventory()
        let vm = NetworkScanViewModel(ownAddresses: { ["192.168.1.2"] }, probe: { _, _ in })
        inv.connect(to: vm, requiresGrant: { false })
        let row = NetworkScanner.Device(serviceName: "192.168.1.10", serviceDomain: "local", serviceType: "tcp")
        row.resolvedIPAddress = "192.168.1.10"
        vm.apply(raw: [row])
        #expect(inv.deleteDevice(rowID: vm.devices[0].id))
        #expect(vm.devices.isEmpty)
    }

    @Test func oldFileWithoutOwnPhoneStillDecodes() throws {
        let json = #"{"id":"6F1B0E0A-0000-4000-8000-000000000001","firstSeen":"2026-11-01T10:00:00Z","lastSeen":"2026-11-02T10:00:00Z"}"#
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let record = try decoder.decode(LANRecord.self, from: Data(json.utf8))
        #expect(record.ownPhone == nil)
        let data = try LANInventoryStore.encode([LANRecord(firstSeen: t0, lastSeen: t0, ownPhone: true)])
        #expect(try LANInventoryStore.decodeLenient(data).records.first?.ownPhone == true)
    }
}
