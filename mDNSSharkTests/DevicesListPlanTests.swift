import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@Suite("Devices list plan") struct DevicesListPlanTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    func lan(_ name: String) -> DiscoveredDevice { DiscoveredDevice(hostname: name, ipAddress: "192.168.1.\(Int.random(in: 2...250))") }

    func peripheral(_ name: String, savedID: UUID? = nil, lastSeen: Date? = nil) -> BLEPeripheral {
        let fields = BLEAdvertisementFields(localName: name, manufacturerData: Data([0x4C, 0x00, 0x01]))
        let parsed = BLEAdvertisementParser(companies: BLECompanyTable(text: "76\tApple, Inc."), services: BLEServiceNameTable(text: ""))
            .parse(fields)
        let seen = lastSeen ?? now
        return BLEPeripheral(id: UUID(), identifiers: [UUID()], parsed: parsed, fields: fields, rssi: -55,
                             rssiHistory: RSSIRingBuffer(), firstSeen: seen, lastSeen: seen,
                             markedStale: false, savedID: savedID, deviceInfo: nil, readState: .idle)
    }

    func saved(_ name: String) -> BLESavedDevice { BLESavedDevice(peripheral: peripheral(name), now: now) }

    /// d1, d2 on the LAN; p1, p2 live and unsaved; s1 saved with no live row.
    struct Fixture {
        var d1: DiscoveredDevice, d2: DiscoveredDevice
        var p1: BLEPeripheral, p2: BLEPeripheral
        var s1: BLESavedDevice
    }

    func fixture() -> Fixture {
        Fixture(d1: lan("tv"), d2: lan("speaker"), p1: peripheral("TV"), p2: peripheral("Watch"), s1: saved("Old lamp"))
    }

    func plan(_ filter: DevicesFilter, _ f: Fixture, peripherals: [BLEPeripheral]? = nil, saved: [BLESavedDevice]? = nil) -> DevicesListPlan {
        DevicesListPlan.make(filter: filter, devices: [f.d1, f.d2], peripherals: peripherals ?? [f.p1, f.p2],
                             saved: saved ?? [f.s1], now: now)
    }

    @Test func lanFilterListsLANOnly() {
        let f = fixture()
        #expect(plan(.lan, f).sections.flatMap(\.rows) == [.lan(f.d1), .lan(f.d2)])
    }

    @Test func bluetoothSectionsAndTitles() {
        let f = fixture()
        var s4 = saved("Desk lamp")
        s4.id = UUID()
        let p4 = peripheral("Desk lamp", savedID: s4.id)
        let p = plan(.bluetooth, f, peripherals: [f.p1, f.p2, p4], saved: [f.s1, s4])
        // The live rows carry no header; only Saved is titled.
        #expect(p.sections.map(\.title) == ["", "Saved"])
        #expect(p.sections[0].rows == [.peripheral(f.p1), .peripheral(f.p2)])
        #expect(p.sections[1].rows == [.peripheral(p4), .saved(f.s1)])
    }

    @Test func expiredPeripheralsAreHidden() {
        let f = fixture()
        let old = peripheral("Gone", lastSeen: now.addingTimeInterval(-121))
        for filter in DevicesFilter.allCases {
            let rows = plan(filter, f, peripherals: [f.p1, f.p2, old]).sections.flatMap(\.rows)
            #expect(!rows.contains(.peripheral(old)), "\(filter)")
        }
    }

    @Test func savedLiveRowIsNotDuplicated() {
        let f = fixture()
        let p4 = peripheral("Old lamp", savedID: f.s1.id)
        let rows = plan(.bluetooth, f, peripherals: [f.p1, f.p2, p4]).sections.flatMap(\.rows)
        #expect(rows.filter { $0 == .peripheral(p4) }.count == 1)
        #expect(!rows.contains(.saved(f.s1)))
    }

    /// Every kind of row at once: unsaved, saved and live, saved only, and a saved row that has expired.
    @Test func noDuplicatesForEveryFilter() {
        let f = fixture()
        var s4 = saved("Desk lamp"); s4.id = UUID()
        var s5 = saved("Garage"); s5.id = UUID()
        let p4 = peripheral("Desk lamp", savedID: s4.id)
        let p5 = peripheral("Garage", savedID: s5.id, lastSeen: now.addingTimeInterval(-400))
        let peripherals = [f.p1, f.p2, p4, p5]
        let savedEntries = [f.s1, s4, s5]
        let nearby = BluetoothViewModel.nearbyCount(peripherals: peripherals, now: now)
        #expect(nearby == 3)

        for filter in DevicesFilter.allCases {
            let rows = plan(filter, f, peripherals: peripherals, saved: savedEntries).sections.flatMap(\.rows)
            // (a) Row ids are unique.
            #expect(Set(rows.map(\.id)).count == rows.count, "\(filter)")
            // (b) A saved entry is never drawn beside its live row.
            for case .saved(let entry) in rows {
                #expect(!rows.contains { if case .peripheral(let p) = $0 { return p.savedID == entry.id } else { return false } }, "\(filter)")
            }
            let peripheralRows = rows.filter { if case .peripheral = $0 { return true } else { return false } }
            switch filter {
            case .bluetooth:
                // (c) Every non-expired peripheral is listed exactly once, matching the status line count.
                #expect(peripheralRows.count == nearby)
                #expect(Set(peripheralRows.map(\.id)).count == nearby)
            case .lan, .nfc:
                #expect(peripheralRows.isEmpty)
            }
        }
    }

    @Test func expiredSavedRowShowsOnceAsSaved() {
        let f = fixture()
        var s5 = saved("Garage"); s5.id = UUID()
        let p5 = peripheral("Garage", savedID: s5.id, lastSeen: now.addingTimeInterval(-400))
        for filter in [DevicesFilter.bluetooth] {
            let rows = plan(filter, f, peripherals: [f.p1, p5], saved: [s5]).sections.flatMap(\.rows)
            #expect(rows.filter { $0 == .saved(s5) }.count == 1, "\(filter)")
            #expect(!rows.contains(.peripheral(p5)), "\(filter)")
        }
    }

    @Test func accessStateTable() {
        #expect(BluetoothAccessState.from(authorization: .denied, power: .poweredOn) == .denied)
        #expect(BluetoothAccessState.from(authorization: .allowed, power: .unsupported) == .unsupported)
        #expect(BluetoothAccessState.from(authorization: .allowed, power: .poweredOff) == .poweredOff)
        #expect(BluetoothAccessState.from(authorization: .undetermined, power: .unknown) == .undetermined)
        #expect(BluetoothAccessState.from(authorization: .allowed, power: .poweredOn) == .ready)
        #expect(BluetoothAccessState.from(authorization: .restricted, power: .unknown) == .restricted)
    }
}

@Suite("Changes in the Devices list") struct DevicesListChangesTests {
    private let device = DiscoveredDevice(hostname: "tv", ipAddress: "192.168.1.30")

    private func plan(_ changes: [LANChangeEvent], devices: [DiscoveredDevice]? = nil) -> DevicesListPlan {
        DevicesListPlan.make(filter: .lan, devices: devices ?? [device], peripherals: [], saved: [], now: Date(), changes: changes)
    }

    private func event(_ kind: LANChangeKind = .firstSeen) -> LANChangeEvent { LANChangeEvent(kind: kind, recordID: UUID(), name: "tv", ip: "192.168.1.30") }

    @Test func changesComeLastAndOnlyWhenThereAreSome() {
        let change = event()
        #expect(plan([change]).sections.map(\.title) == [DevicesListPlan.onlineTitle, DevicesListPlan.changesTitle])
        #expect(plan([change]).sections[1].rows == [.change(change)])
        #expect(plan([]).sections.map(\.title) == [DevicesListPlan.onlineTitle])
        #expect(plan([change], devices: []).isEmpty)
    }

    @Test func aLongListIsCutAndRowIDsStayUnique() {
        let p = plan((0..<8).map { _ in event() })
        #expect(p.sections[1].rows.count == DevicesListPlan.shownChanges)
        #expect(p.sections[1].hidden == 8 - DevicesListPlan.shownChanges)
        let ids = p.sections.flatMap(\.rows).map(\.id)
        #expect(Set(ids).count == ids.count)
    }

    @Test func foldsAreRememberedAsText() {
        var folded = FoldedSections.devicesDefault
        #expect(folded.contains(DevicesListPlan.notSeenTitle) && !folded.contains(DevicesListPlan.onlineTitle))
        folded.toggle(DevicesListPlan.notSeenTitle)
        folded.toggle(DevicesListPlan.onlineTitle)
        #expect(FoldedSections(rawValue: folded.rawValue) == folded)
        #expect(FoldedSections(rawValue: "") == FoldedSections(titles: []))
    }

    @Test func rowWording() {
        var ports = event(.portsChanged)
        ports.opened = [5000, 5001]
        ports.closed = [8080]
        #expect(LANChangeRowModel(event: ports).detail == "5000, 5001 open · 8080 closed")
        var certificate = event(.certificateChanged)
        certificate.port = 443
        certificate.previousSHA256 = "aa"
        certificate.currentSHA256 = "bb"
        #expect(LANChangeRowModel(event: certificate).detail == "Port 443")
        #expect(ChangeLogLine(time: Date(), event: certificate).detail == "443 · aa → bb")
        certificate.previousSHA256 = "913724bf483e"
        #expect(ChangeLogLine(time: Date(), event: certificate).detail == "443 · 913724 → bb")
        #expect(ChangeLogLine(time: Date(), event: certificate).warning == nil)
        certificate.identityChanged = true
        #expect(LANChangeRowModel(event: certificate).detail == "Port 443 · new name or issuer")
        #expect(ChangeLogLine(time: Date(), event: certificate).warning == "New name or issuer")
        #expect(LANChangeRowModel(event: event()).detail == "192.168.1.30")
        #expect(LANChangeRowModel(event: event(), maker: "Hewlett Packard").name == "Hewlett Packard · \(event().name)")
        var missing = event(.notSeen)
        #expect(LANChangeRowModel(event: missing, maker: "Hewlett Packard").name == missing.name)
        #expect(LANChangeRowModel(event: missing).detail.isEmpty)
        missing.lastSeen = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(LANChangeRowModel(event: missing).detail.hasPrefix("Last seen "))
    }

    @Test func theLogGroupsADayAndKeepsNetworksApart() throws {
        let calendar = Calendar.current, noon = try #require(calendar.date(bySettingHour: 12, minute: 0, second: 0, of: Date(timeIntervalSince1970: 1_800_000_000)))
        func scan(_ hours: Double, _ subnet: String, _ changes: Int = 1) -> LANScanEntry {
            let start = noon.addingTimeInterval(hours * 3600)
            return LANScanEntry(startedAt: start, updatedAt: start, network: LANNetwork(subnet: subnet), wifi: nil, bound: [], seen: [], snapshots: [:],
                                events: (0..<changes).map { _ in LANChangeEvent(kind: .notSeen, recordID: UUID(), name: "tv") })
        }
        let home = "192.168.1.0/24", other = "10.0.0.0/24"
        let days = ChangeLogDay.days([scan(3, home), scan(2, home, 2), scan(1, other), scan(0, home), scan(-24, home), scan(-25, home, 0)])
        #expect(days.map(\.network) == [home, other, home, home])
        #expect(days.map(\.lines.count) == [3, 1, 1, 1])
        #expect(days[0].lines.map(\.clock) == ["15:00", "14:00", "14:00"])
        #expect(days[0].lines[0].tag == "GONE")
    }

    @Test func theFooterSaysWhenANetworkCannotBeRecognised() {
        var entry = LANScanEntry(startedAt: Date(), updatedAt: Date(), network: LANNetwork(subnet: "192.168.1.0/24"), wifi: nil,
                                 bound: [], seen: [], snapshots: [:], events: [])
        #expect(ChangeHistoryText.footer(for: entry).contains("no router ID or Wi-Fi name"))
        entry.wifi = WiFiNetwork(ssid: "Example")
        #expect(ChangeHistoryText.footer(for: entry) == ChangeHistoryText.addressOnly)
        entry.network.gatewayMAC = "3c:aa:00:00:00:01"
        #expect(ChangeHistoryText.network(entry) == "192.168.1.0/24 · Example")
    }
}

@Suite("Bluetooth access view") struct BluetoothAccessViewTests {
    @Test func wordingAndSettingsButton() {
        #expect(BluetoothAccessView.undeterminedTitle == "Nearby Bluetooth is not set up")
        #expect(BluetoothAccessView.poweredOffText == "Turn on Bluetooth in Control Center.")
        #expect(BluetoothAccessView.undeterminedNote == "Nothing connects to your devices. Your phone only listens.")
        #expect(BluetoothAccessView.showsOpenSettings(.denied))
        for state in [BluetoothAccessState.poweredOff, .restricted, .unsupported, .undetermined, .ready] {
            #expect(!BluetoothAccessView.showsOpenSettings(state), "\(state)")
        }
    }
}

@Suite("Bluetooth row detail line") struct BLERowDetailLineTests {
    @Test func unknownTypeIsNotRepeated() {
        #expect(BLEPeripheralRowView.companyLine(company: "Garmin", typeLabel: "Unknown") == "Garmin")
        #expect(BLEPeripheralRowView.companyLine(company: nil, typeLabel: "Unknown") == "")
        #expect(BLEPeripheralRowView.companyLine(company: "Apple, Inc.", typeLabel: "Earbuds") == "Apple, Inc. · Earbuds")
        #expect(BLEPeripheralRowView.companyLine(company: nil, typeLabel: "Speaker") == "Speaker")
    }
}

@Suite("Bluetooth scan status line") struct BLEScanStatusLineTests {
    @Test func wording() {
        #expect(DevicesView.scanningText(found: 12) == "Scanning · 12 found")
        let idle = DevicesView.idleText(nearby: 40, scannedAt: Date(timeIntervalSince1970: 1_800_000_000))
        #expect(idle.hasPrefix("40 nearby · Last scan "))
        #expect(idle.count > "40 nearby · Last scan ".count)
    }
}
