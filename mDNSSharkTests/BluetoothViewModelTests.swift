import Testing
import Foundation
import Combine
import DeviceFingerprint
import WidgetSnapshot
@testable import mDNSShark

/// Shared helpers for the Bluetooth view model suites.
@MainActor
enum BLEVMHarness {
    nonisolated static let sonos: UInt16 = 0x05A7
    nonisolated static let apple: UInt16 = 0x004C
    static let parser = BLEAdvertisementParser(companies: BLECompanyTable(text: "76\tApple, Inc.\n1447\tSonos, Inc."),
                                               services: BLEServiceNameTable(text: ""))

    static func tempStore() -> BLEDeviceStore {
        BLEDeviceStore(fileURL: FileManager.default.temporaryDirectory.appendingPathComponent("ble-vm-\(UUID().uuidString)/saved.json"))
    }

    static func makeVM(auth: BLEAuthorization = .allowed, central: FakeBLECentral? = nil,
                       store: BLEDeviceStore? = nil, now: (() -> Date)? = nil)
        -> (vm: BluetoothViewModel, factory: CentralFactory, auth: Box<BLEAuthorization>) {
        let factory = CentralFactory(central ?? FakeBLECentral())
        let authBox = Box(auth)
        let vm = BluetoothViewModel(makeCentral: { factory.make() }, authorization: { authBox.value },
                                    store: store ?? tempStore(), parser: parser, now: now ?? Date.init,
                                    publishInterval: .milliseconds(20))
        return (vm, factory, authBox)
    }

    static func sighting(_ id: UUID = UUID(), name: String? = nil, company: UInt16 = apple, rssi: Int = -60, at: Date = Date()) -> BLESighting {
        let mfg = Data([UInt8(company & 0xFF), UInt8(company >> 8), 0x01])
        return BLESighting(identifier: id, fields: BLEAdvertisementFields(localName: name, manufacturerData: mfg), rssi: rssi, at: at)
    }

    /// Polls until `condition` holds or `timeout` passes, so slow parallel runs do not race fixed sleeps.
    static func waitUntil(_ timeout: Duration = .seconds(30), _ condition: () -> Bool) async throws {
        let clock = ContinuousClock()
        let deadline = clock.now + timeout
        while !condition(), clock.now < deadline { try await Task.sleep(for: .milliseconds(5)) }
    }

    /// Waits for the 20 ms publish tick to drain every pending sighting.
    static func settle(_ vm: BluetoothViewModel) async throws {
        try await Task.sleep(for: .milliseconds(5))
        try await waitUntil { !vm.hasPendingPublish }
    }
}

@MainActor @Suite("BluetoothViewModel", .timeLimit(.minutes(1))) struct BluetoothViewModelTests {
    typealias H = BLEVMHarness

    @Test func deniedNeverCreatesCentralOrScans() async {
        for auth in [BLEAuthorization.denied, .restricted] {
            let (vm, factory, _) = H.makeVM(auth: auth)
            vm.allowAndScan()
            #expect(factory.created == 0)
            #expect(vm.isScanning == false)
            #expect(vm.authorization == auth)
            #expect(vm.widgetUpdate() == .clear)
            #expect(vm.startScanIfAuthorized() == false)
            #expect(factory.created == 0)
        }
    }

    @Test func headerPathNeverCreatesCentralWhenUndetermined() {
        let (vm, factory, _) = H.makeVM(auth: .undetermined)
        #expect(vm.startScanIfAuthorized() == false)
        #expect(factory.created == 0)
        #expect(vm.isScanning == false)
    }

    @Test func headerPathScansWhenAllowed() {
        let (vm, factory, _) = H.makeVM(auth: .allowed, central: FakeBLECentral(powerState: .poweredOn))
        #expect(vm.startScanIfAuthorized() == true)
        #expect(factory.created == 1)
        #expect(factory.fake.startCalls == [true])
        #expect(vm.isScanning)
        #expect(vm.powerState == .poweredOn)
        // A second call while scanning does not start twice or make another central.
        #expect(vm.startScanIfAuthorized() == true)
        #expect(factory.fake.startCalls == [true])
        #expect(factory.created == 1)
    }

    @Test func allowAndScanWaitsForPowerOn() {
        let (vm, factory, auth) = H.makeVM(auth: .undetermined, central: FakeBLECentral(powerState: .unknown))
        vm.allowAndScan()
        #expect(factory.created == 1)
        #expect(factory.fake.startCalls.isEmpty)
        #expect(vm.isScanning == false)
        auth.value = .allowed
        factory.fake.power(.poweredOn)
        #expect(factory.fake.startCalls == [true])
        #expect(vm.isScanning)
        #expect(vm.authorization == .allowed)
        #expect(vm.powerState == .poweredOn)
    }

    @Test func promptAnsweredWithDenyNeverScans() {
        let (vm, factory, auth) = H.makeVM(auth: .undetermined, central: FakeBLECentral(powerState: .unknown))
        vm.allowAndScan()
        auth.value = .denied
        factory.fake.power(.unknown)
        #expect(vm.authorization == .denied)
        factory.fake.power(.poweredOn)
        #expect(factory.fake.startCalls.isEmpty)
        #expect(vm.isScanning == false)
        #expect(vm.widgetUpdate() == .clear)
    }

    @Test func promptSceneInactiveDefersStartUntilActive() {
        let (vm, factory, auth) = H.makeVM(auth: .undetermined, central: FakeBLECentral(powerState: .unknown))
        vm.allowAndScan()
        vm.scenePhaseChanged(isActive: false)
        auth.value = .allowed
        factory.fake.power(.poweredOn)
        #expect(factory.fake.startCalls.isEmpty)
        vm.scenePhaseChanged(isActive: true)
        #expect(factory.fake.startCalls == [true])
        #expect(vm.isScanning)
    }

    @Test func unsupportedStopsAndDoesNotCrash() {
        let (vm, factory, _) = H.makeVM(auth: .allowed, central: FakeBLECentral(powerState: .unsupported))
        #expect(vm.startScanIfAuthorized() == false)
        #expect(vm.isScanning == false)
        #expect(vm.powerState == .unsupported)
        #expect(factory.fake.startCalls.isEmpty)
        vm.allowAndScan()
        #expect(factory.fake.startCalls.isEmpty)
        #expect(factory.created == 1)
    }

    @Test func powerLossMidScanStopsAndFreezes() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp")))
        factory.fake.power(.poweredOff)
        #expect(vm.isScanning == false)
        #expect(vm.powerState == .poweredOff)
        #expect(vm.lastScanSummary?.nearby == 1)
        #expect(vm.hasScannedThisSession)
        // Power coming back does not restart a scan on its own.
        factory.fake.power(.poweredOn)
        #expect(factory.fake.startCalls == [true])
    }

    @Test func publishingIsThrottled() async throws {
        let (vm, factory, _) = H.makeVM()
        let emissions = Box(0)
        let sink = vm.$peripherals.sink { _ in emissions.value += 1 }
        vm.startScanIfAuthorized()
        for i in 0..<50 { factory.fake.subject.send(.sighting(H.sighting(name: "Device \(i)"))) }
        #expect(vm.peripherals.isEmpty)
        try await Task.sleep(for: .milliseconds(100))
        try await H.settle(vm)
        #expect(emissions.value <= 3)
        #expect(vm.peripherals.count == 50)
        sink.cancel()
    }

    @Test func rotatedIdentifierDoesNotDuplicateRow() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Sonos Roam", company: H.sonos)))
        factory.fake.subject.send(.sighting(H.sighting(name: "Sonos Roam", company: H.sonos)))
        try await H.settle(vm)
        #expect(vm.peripherals.count == 1)
        #expect(vm.peripherals.first?.identifiers.count == 2)
    }

    @Test func rowsSortClosestFirstBySmoothedSignal() async throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let (vm, factory, _) = H.makeVM(now: { t0 + 5 })
        vm.startScanIfAuthorized()
        let b = UUID(), c = UUID()
        factory.fake.subject.send(.sighting(H.sighting(b, name: "B", rssi: -50, at: t0)))
        factory.fake.subject.send(.sighting(H.sighting(c, name: "C", rssi: -70, at: t0 + 1)))
        factory.fake.subject.send(.sighting(H.sighting(name: "A", rssi: -70, at: t0 + 1)))
        try await H.settle(vm)
        #expect(vm.peripherals.map(\.displayName) == ["B", "A", "C"])
        // Means: D -20, C -50, A -70, B -72.5.
        factory.fake.subject.send(.sighting(H.sighting(c, name: "C", rssi: -30, at: t0 + 2)))
        factory.fake.subject.send(.sighting(H.sighting(b, name: "B", rssi: -95, at: t0 + 2)))
        factory.fake.subject.send(.sighting(H.sighting(name: "D", rssi: -20, at: t0 + 3)))
        try await H.settle(vm)
        #expect(vm.peripherals.map(\.displayName) == ["D", "C", "A", "B"])
    }

    // MARK: Devices connected to this iPhone

    private static let start = Date(timeIntervalSince1970: 1_800_000_000)

    private func band(_ id: UUID, at: TimeInterval = 0, services: [String] = ["180D"]) -> BLESighting {
        var fields = BLEAdvertisementFields(cachedName: "Band 5")
        fields.connectedServiceUUIDs = services
        return BLESighting(identifier: id, fields: fields, rssi: BLESighting.noReading, at: Self.start + at, isConnected: true)
    }

    private func line(_ p: BLEPeripheral) -> String {
        BLEPeripheralRowView.detailLine(company: p.parsed.companyName, typeLabel: p.typeLabel, connection: p.connectionTexts, rssi: p.hasSignal ? p.rssi : nil,
                                        distance: p.distance.label, lastSeenSeconds: nil)
    }

    @Test func aConnectedDeviceIsListedThoughItIsSilent() async throws {
        let clock = Box(Self.start)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        let id = UUID()
        factory.fake.connected = [band(id)]
        vm.startScanIfAuthorized()
        try await H.settle(vm)
        let row = try #require(vm.peripherals.first)
        #expect(vm.peripherals.count == 1 && row.displayName == "Band 5" && row.kind == .health && row.connectedAt == Self.start)
        #expect(line(row).contains("Connected to this iPhone") && !line(row).contains("dBm") && !line(row).contains("Far"))
        #expect(vm.log.isEmpty && factory.fake.readCalls.isEmpty && vm.seenThisScanCount == 1)

        factory.fake.subject.send(.sighting(H.sighting(id, name: "Band 5", rssi: -60, at: Self.start + 1)))
        try await H.settle(vm)
        let heard = try #require(vm.peripherals.first)
        #expect(vm.peripherals.count == 1 && line(heard).contains("Connected to this iPhone") && line(heard).contains("-60 dBm"))

        // It left before the next scan.
        vm.stopScan(reason: .user)
        factory.fake.connected = []
        clock.value = Self.start + 30
        vm.startScanIfAuthorized()
        #expect(vm.peripherals.first?.connectedAt == nil && vm.peripherals.first?.connectionTexts == [])
        #expect(factory.fake.connectedCalls == 2)
    }

    @Test func aConnectedDeviceJoinsItsSilentRowButNotOneStillHeard() async throws {
        let clock = Box(Self.start)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        let old = UUID(), connected = UUID()
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(old, name: "Band 5", at: Self.start)))
        try await H.settle(vm)
        vm.stopScan(reason: .user)
        factory.fake.connected = [band(connected, at: 20)]
        clock.value = Self.start + 20
        vm.startScanIfAuthorized()
        #expect(vm.peripherals.count == 1 && vm.peripherals.first?.identifiers == [old, connected])
        #expect(vm.peripherals.first?.hasSignal == false)

        factory.fake.subject.send(.sighting(H.sighting(old, name: "Band 5", at: Self.start + 23)))
        try await H.settle(vm)
        #expect(vm.peripherals.count == 2)
        let split = try #require(vm.peripherals.first { $0.identifiers == [connected] }), first = try #require(vm.peripherals.first { $0.identifiers == [old] })
        #expect(split.connectedAt != nil && !split.hasSignal && first.connectedAt == nil && first.hasSignal)
        #expect(split.parsed.connectedServices == ["180D"] && first.parsed.connectedServices.isEmpty)
        // Without a signal it sorts last.
        #expect(vm.peripherals.last?.id == split.id)
    }

    @Test func connectionsAreNotReadWithoutPermissionOrPower() {
        for (auth, power) in [(BLEAuthorization.denied, BLEPowerState.poweredOn), (.undetermined, .poweredOn), (.allowed, .poweredOff)] {
            let (vm, factory, _) = H.makeVM(auth: auth, central: FakeBLECentral(powerState: power))
            vm.startScanIfAuthorized()
            #expect(factory.fake.connectedCalls == 0)
        }
    }

    private let flip = SystemConnection(kind: .audio, name: "JBL Flip 5", uid: "00:21:3C:65:41:CE-tacl", portType: "A2DP")
    private let pad = SystemConnection(kind: .controller, name: "DualShock 4 Wireless Controller", vendorName: "DualShock 4 Wireless Controller", productCategory: "DualShock 4")

    @Test func audioDevicesAndControllersAreListed() async throws {
        let clock = Box(Self.start)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        factory.fake.system = [flip, SystemConnection(kind: .audio, name: "JBL Flip 5", uid: "00:21:3C:65:41:CE-tsco", portType: "HFP"), pad]
        vm.startScanIfAuthorized()
        #expect(vm.peripherals.count == 2 && vm.log.isEmpty && vm.seenThisScanCount == 2)
        let speaker = try #require(vm.peripherals.first { $0.kind == .audio }), controller = try #require(vm.peripherals.first { $0.kind == .inputDevice })
        #expect(speaker.displayName == "JBL Flip 5" && line(speaker).contains("Connected to this iPhone (audio)") && !line(speaker).contains("dBm"))
        #expect(speaker.system.map(\.portType) == ["A2DP", "HFP"])
        #expect(controller.displayName == pad.name && controller.connectionTexts == ["Connected to this iPhone (game controller)"])
        // The same device keeps its row in the next scan, and one that left is gone.
        vm.stopScan(reason: .user)
        factory.fake.system = [flip]
        clock.value = Self.start + 30
        vm.startScanIfAuthorized()
        #expect(vm.peripherals.map(\.id) == [speaker.id])
        await vm.readDeviceInfo(speaker.id)
        #expect(factory.fake.readCalls.isEmpty)
    }

    @Test func anAudioDeviceThatAdvertisesIsOneRow() async throws {
        let clock = Box(Self.start)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        factory.fake.system = [SystemConnection(kind: .audio, name: "band 5", uid: "Speaker-7", portType: "A2DP")]
        vm.startScanIfAuthorized()
        let own = try #require(vm.peripherals.first)
        factory.fake.subject.send(.sighting(H.sighting(name: "Band 5", rssi: -60, at: Self.start + 1)))
        try await H.settle(vm)
        let row = try #require(vm.peripherals.first)
        #expect(vm.peripherals.count == 1 && line(row).contains("Connected to this iPhone (audio)") && line(row).contains("-60 dBm"))
        // A page opened on the first row follows the device.
        #expect(vm.peripheral(id: own.id)?.id == row.id && vm.seenThisScanCount == 1)
        vm.stopScan(reason: .user)
        factory.fake.system = []
        clock.value = Self.start + 20
        vm.startScanIfAuthorized()
        #expect(vm.peripherals.count == 1 && vm.peripherals.first?.connectionTexts == [])
    }

    /// Seen on a real headset: the audio route and the advertisement differ by "LE-".
    @Test(arguments: ["LE-Acme Ultra", "LE_Acme Ultra"]) func anAudioDeviceWithAPrefixedNameIsOneRow(name: String) async throws {
        let (vm, factory, _) = H.makeVM()
        factory.fake.system = [SystemConnection(kind: .audio, name: "Acme Ultra", uid: "Headset-1", portType: "A2DP")]
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: name, rssi: -60, at: Self.start + 1)))
        factory.fake.subject.send(.sighting(H.sighting(name: "LED Strip", rssi: -60, at: Self.start + 1)))
        try await H.settle(vm)
        let rows = vm.peripherals.filter { !$0.connectionTexts.isEmpty }
        #expect(vm.peripherals.count == 2 && rows.count == 1)
        #expect(rows.first?.parsed.displayName == name && rows.first?.connectionTexts == ["Connected to this iPhone (audio)"])
    }

    // MARK: No duplicates

    @Test func rotationKeepsOneRowAndReadsTheNewestIdentifier() async throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = Box(t0)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        factory.fake.readResult = .success(BLEDeviceInfo(manufacturer: "Sonos"))
        vm.startScanIfAuthorized()
        let a = UUID(), b = UUID(), c = UUID()
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Roam", company: H.sonos, at: t0)))
        factory.fake.subject.send(.sighting(H.sighting(b, name: "Roam", company: H.sonos, at: t0 + 1)))
        factory.fake.subject.send(.sighting(H.sighting(b, company: H.sonos, at: t0 + 2)))
        factory.fake.subject.send(.sighting(H.sighting(c, company: H.sonos, at: t0 + 30)))
        factory.fake.subject.send(.sighting(H.sighting(c, name: "Roam", company: H.sonos, at: t0 + 30.5)))
        clock.value = t0 + 31
        try await H.settle(vm)
        #expect(vm.peripherals.count == 1)
        let row = try #require(vm.peripherals.first)
        #expect(row.identifiers == [a, b, c])
        #expect(row.displayName == "Roam")
        await vm.readDeviceInfo(row.id)
        #expect(factory.fake.readCalls == [c])
        vm.stopScan(reason: .user)
        #expect(vm.lastScanSummary?.nearby == 1)
    }

    @Test func simultaneousSameNameDevicesAreTwoRowsAndBothCounted() async throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = Box(t0)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        vm.startScanIfAuthorized()
        clock.value = t0 + 4
        let a = UUID(), b = UUID()
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Roam", company: H.sonos, at: t0)))
        factory.fake.subject.send(.sighting(H.sighting(b, name: "Roam", company: H.sonos, at: t0 + 0.5)))
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Roam", company: H.sonos, at: t0 + 3)))
        try await H.settle(vm)
        #expect(vm.peripherals.count == 2)
        #expect(vm.seenThisScanCount == 2)
        let split = try #require(vm.peripherals.first { $0.identifiers == [b] })
        await vm.readDeviceInfo(split.id)
        #expect(factory.fake.readCalls == [b])
        vm.stopScan(reason: .user)
        #expect(vm.lastScanSummary?.nearby == 2)
    }

    @Test func splitRowHeardOnlyInAnEarlierScanIsNotCounted() async throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = Box(t0)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        let a = UUID(), b = UUID()
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Roam", at: t0)))
        factory.fake.subject.send(.sighting(H.sighting(b, name: "Roam", at: t0 + 0.5)))
        try await H.settle(vm)
        vm.stopScan(reason: .user)
        #expect(vm.lastScanSummary?.nearby == 1)
        clock.value = t0 + 5
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Roam", at: t0 + 5)))
        try await H.settle(vm)
        #expect(vm.peripherals.count == 2)
        #expect(vm.seenThisScanCount == 1)
        vm.stopScan(reason: .user)
        #expect(vm.lastScanSummary?.nearby == 1)
    }

    @Test func splitDropsARedirectThatNoLongerFitsTheRow() async throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = Box(t0)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        vm.startScanIfAuthorized()
        let a = UUID(), b = UUID()
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Lamp", at: t0)))
        factory.fake.subject.send(.sighting(H.sighting(b, at: t0 + 30)))
        factory.fake.subject.send(.sighting(H.sighting(b, name: "Lamp", at: t0 + 30.5)))
        clock.value = t0 + 31
        try await H.settle(vm)
        #expect(vm.peripherals.count == 1)
        let survivor = try #require(vm.peripherals.first)
        let foldedID = try #require(vm.log.first { $0.peripheralID != survivor.id }?.peripheralID)
        #expect(vm.peripheral(id: foldedID)?.id == survivor.id)
        // a is heard again 3 s after b joined: two devices, so b splits off and the old redirect must go.
        clock.value = t0 + 34
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Lamp", at: t0 + 33.5)))
        try await H.settle(vm)
        #expect(vm.peripherals.count == 2)
        #expect(vm.peripheral(id: foldedID) == nil)
        #expect(vm.peripheral(id: survivor.id)?.identifiers == [a])
    }

    @Test func rotateWhileSavedAttachesToExactlyOneRow() async throws {
        let store = H.tempStore()
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let (first, firstFactory, _) = H.makeVM(store: store, now: { t0 })
        first.startScanIfAuthorized()
        firstFactory.fake.subject.send(.sighting(H.sighting(name: "Lamp", at: t0)))
        try await H.settle(first)
        first.addToDevices(try #require(first.peripherals.first).id)
        let saved = try #require(first.saved.first)

        // Rotation: one device moves from a to b.
        let clock = Box(t0 + 100)
        let (vm, factory, _) = H.makeVM(store: store, now: { clock.value })
        vm.startScanIfAuthorized()
        let a = UUID(), b = UUID()
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Lamp", at: t0 + 100)))
        factory.fake.subject.send(.sighting(H.sighting(b, at: t0 + 130)))
        factory.fake.subject.send(.sighting(H.sighting(b, name: "Lamp", at: t0 + 130.5)))
        clock.value = t0 + 131
        try await H.settle(vm)
        #expect(vm.peripherals.count == 1)
        #expect(vm.peripherals.filter { $0.savedID == saved.id }.count == 1)

        // Two devices at once: the saved entry stays on one row.
        let (both, bothFactory, _) = H.makeVM(store: store, now: { t0 + 204 })
        both.startScanIfAuthorized()
        let x = UUID(), y = UUID()
        bothFactory.fake.subject.send(.sighting(H.sighting(x, name: "Lamp", at: t0 + 200)))
        bothFactory.fake.subject.send(.sighting(H.sighting(y, name: "Lamp", at: t0 + 200.5)))
        bothFactory.fake.subject.send(.sighting(H.sighting(x, name: "Lamp", at: t0 + 203)))
        try await H.settle(both)
        #expect(both.peripherals.count == 2)
        #expect(both.peripherals.filter { $0.savedID == saved.id }.count == 1)
        let plan = DevicesListPlan.make(filter: .bluetooth, devices: [], peripherals: both.peripherals, saved: both.saved, now: t0 + 204)
        #expect(!plan.sections.flatMap(\.rows).contains(.saved(try #require(both.saved.first))))
    }

    @Test func aSavedDeviceAttachesByAnyCompanyItSent() async throws {
        let store = H.tempStore()
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let (first, firstFactory, _) = H.makeVM(store: store, now: { t0 })
        first.startScanIfAuthorized()
        firstFactory.fake.subject.send(.sighting(H.sighting(name: "Lamp", company: H.sonos, at: t0)))
        try await H.settle(first)
        first.addToDevices(try #require(first.peripherals.first).id)

        let (vm, factory, _) = H.makeVM(store: store, now: { t0 + 101 })
        vm.startScanIfAuthorized()
        let id = UUID()
        factory.fake.subject.send(.sighting(H.sighting(id, name: "Lamp", company: H.apple, at: t0 + 100)))
        #expect(vm.peripherals.first?.savedID == nil)
        factory.fake.subject.send(.sighting(H.sighting(id, name: "Lamp", company: H.sonos, at: t0 + 101)))
        try await H.settle(vm)
        #expect(vm.peripherals.count == 1 && vm.peripherals.first?.savedID == first.saved.first?.id)
    }

    @Test func quietRowAbsorbsSuccessorOnTick() async throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = Box(t0 + 3.5)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        vm.startScanIfAuthorized()
        let a = UUID(), b = UUID(), c = UUID()
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Roam", at: t0)))
        factory.fake.subject.send(.sighting(H.sighting(b, name: "Roam", at: t0)))
        factory.fake.subject.send(.sighting(H.sighting(a, name: "Roam", at: t0 + 3)))
        factory.fake.subject.send(.sighting(H.sighting(c, name: "Roam", at: t0 + 3.2)))
        try await H.settle(vm)
        #expect(vm.peripherals.count == 3)
        let rowA = try #require(vm.peripherals.first { $0.identifiers == [a] })
        let rowC = try #require(vm.peripherals.first { $0.identifiers == [c] })
        clock.value = t0 + 14
        factory.fake.subject.send(.sighting(H.sighting(b, name: "Roam", at: t0 + 14)))
        factory.fake.subject.send(.sighting(H.sighting(c, name: "Roam", at: t0 + 14)))
        try await H.settle(vm)
        #expect(vm.peripherals.count == 2)
        #expect(vm.peripheral(id: rowC.id)?.id == rowA.id)
        #expect(vm.seenThisScanCount == 2)
        factory.fake.readResult = .success(BLEDeviceInfo(manufacturer: "Sonos"))
        await vm.readDeviceInfo(rowA.id)
        #expect(factory.fake.readCalls == [c])
    }

    @Test func removeFromListDropsOnlyUnsavedRows() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp")))
        factory.fake.subject.send(.sighting(H.sighting(name: "Desk")))
        try await H.settle(vm)
        let lamp = try #require(vm.peripherals.first { $0.displayName == "Lamp" })
        let desk = try #require(vm.peripherals.first { $0.displayName == "Desk" })
        vm.addToDevices(desk.id)
        vm.removeFromList(desk.id)
        #expect(vm.peripherals.contains { $0.id == desk.id })
        vm.removeFromList(lamp.id)
        #expect(!vm.peripherals.contains { $0.id == lamp.id })
    }

    @Test func findMyBeaconIsNeverConnectedTo() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized()
        let fields = BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00, 0x12, 0x02, 0x00, 0x00]), isConnectable: true)
        factory.fake.subject.send(.sighting(BLESighting(identifier: UUID(), fields: fields, rssi: -60, at: Date())))
        try await H.settle(vm)
        let row = try #require(vm.peripherals.first)
        #expect(row.parsed.kind == .findMy)
        await vm.readDeviceInfo(row.id)
        #expect(vm.peripheral(id: row.id)?.readState == .failed(.notOffered))
        #expect(factory.fake.readCalls.isEmpty)
    }

    @Test func secondReadIsBusyAndLeavesTheFirstRunning() async throws {
        let (vm, factory, _) = H.makeVM()
        factory.fake.readDelay = .seconds(30)
        factory.fake.readResult = .success(BLEDeviceInfo(manufacturer: "Acme"))
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp")))
        factory.fake.subject.send(.sighting(H.sighting(name: "Desk")))
        try await H.settle(vm)
        let lamp = try #require(vm.peripherals.first { $0.displayName == "Lamp" })
        let desk = try #require(vm.peripherals.first { $0.displayName == "Desk" })
        let read = Task { await vm.readDeviceInfo(lamp.id) }
        // The fake records the call from inside the read task, which may start a moment after `.reading` publishes.
        try await H.waitUntil { vm.peripheral(id: lamp.id)?.readState == .reading && factory.fake.readCalls.count == 1 }
        await vm.readDeviceInfo(desk.id)
        #expect(vm.peripheral(id: desk.id)?.readState == .failed(.busy))
        #expect(vm.peripheral(id: lamp.id)?.readState == .reading)
        #expect(factory.fake.readCalls.count == 1)
        #expect(BluetoothCardView.failureText(.busy) == "Another read is running.")
        vm.scenePhaseChanged(isActive: false)
        await read.value
        #expect(vm.peripheral(id: lamp.id)?.readState == .failed(.timedOut))
        #expect(factory.fake.cancelledReads == 1)
    }

    @Test func expiredSavedRowIsKeptAfterTick() async throws {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = Box(t0)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Sonos Roam", company: H.sonos, at: t0)))
        try await H.settle(vm)
        vm.addToDevices(try #require(vm.peripherals.first).id)
        vm.stopScan(reason: .user)
        clock.value = t0 + 400
        vm.scenePhaseChanged(isActive: false)
        vm.scenePhaseChanged(isActive: true)
        #expect(vm.peripherals.count == 1)
        #expect(vm.hasScannedThisSession)
    }

    @Test func timeoutEndsScanAndFreezesSummary() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized(duration: 0.05)
        factory.fake.subject.send(.sighting(H.sighting(name: "One")))
        factory.fake.subject.send(.sighting(H.sighting(name: "Two")))
        try await H.waitUntil { !vm.isScanning }
        #expect(vm.isScanning == false)
        #expect(vm.lastScanSummary?.nearby == 2)
        #expect(vm.hasScannedThisSession)
        #expect(factory.fake.stopCalls == 1)
    }

    @Test func sceneInactiveStopsAndReturnMarksStale() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "One")))
        factory.fake.subject.send(.sighting(H.sighting(name: "Two")))
        try await H.settle(vm)
        vm.scenePhaseChanged(isActive: false)
        #expect(factory.fake.stopCalls == 1)
        #expect(vm.isScanning == false)
        #expect(vm.lastScanSummary?.nearby == 2)
        vm.scenePhaseChanged(isActive: true)
        #expect(vm.peripherals.count == 2)
        #expect(vm.peripherals.allSatisfy { $0.markedStale })
        #expect(vm.peripherals.allSatisfy { $0.lifecycle(now: Date()) == .dim })
        // Returning to the foreground does not start a scan by itself.
        #expect(factory.fake.startCalls == [true])
    }

    @Test func pausedTimeDoesNotAge() {
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let clock = Box(t0)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp", at: t0)))
        clock.value = t0 + 10
        vm.scenePhaseChanged(isActive: false)
        clock.value = t0 + 1000
        vm.scenePhaseChanged(isActive: true)
        #expect(vm.peripherals.count == 1)
        guard let p = vm.peripherals.first else { return }
        #expect(p.markedStale)
        #expect(p.lifecycle(now: t0 + 1010) == .dim)
        #expect(p.lastSeen == t0)
    }

    @Test func addToDevicesSavesStableFieldsAndMarksRow() async throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("ble-vm-\(UUID().uuidString)/saved.json")
        let store = BLEDeviceStore(fileURL: url)
        // Whole seconds, because the store writes ISO 8601 dates without fractions.
        let t = Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down))
        let (vm, factory, _) = H.makeVM(store: store, now: { t })
        vm.startScanIfAuthorized()
        let identifier = UUID()
        factory.fake.subject.send(.sighting(H.sighting(identifier, name: "Lamp", at: t)))
        try await H.settle(vm)
        let row = try #require(vm.peripherals.first)
        vm.addToDevices(row.id)
        #expect(vm.saved.count == 1)
        let saved = try #require(vm.saved.first)
        #expect(saved.name == "Lamp")
        #expect(saved.companyID == H.apple)
        #expect(vm.peripherals.first?.savedID == saved.id)
        #expect(vm.peripheral(id: row.id)?.savedID == saved.id)
        // Adding twice keeps one entry; the CoreBluetooth identifier never reaches the file.
        vm.addToDevices(row.id)
        #expect(vm.saved.count == 1)
        let reloaded = BLEDeviceStore(fileURL: url)
        reloaded.load()
        #expect(reloaded.devices == vm.saved)
        let text = try String(contentsOf: url, encoding: .utf8)
        #expect(!text.contains(identifier.uuidString))
    }

    @Test func forgetAndMergeSaved() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp")))
        factory.fake.subject.send(.sighting(H.sighting(name: "Desk", rssi: -80)))
        try await H.settle(vm)
        let lamp = try #require(vm.peripherals.first { $0.displayName == "Lamp" })
        let desk = try #require(vm.peripherals.first { $0.displayName == "Desk" })
        vm.addToDevices(lamp.id)
        vm.addToDevices(desk.id)
        let lampSaved = try #require(vm.peripheral(id: lamp.id)?.savedID)
        let deskSaved = try #require(vm.peripheral(id: desk.id)?.savedID)
        vm.mergeSaved(deskSaved, into: lampSaved)
        #expect(vm.saved.map(\.id) == [lampSaved])
        #expect(vm.peripheral(id: desk.id)?.savedID == lampSaved)
        vm.forgetSaved(lampSaved)
        #expect(vm.saved.isEmpty)
        #expect(vm.peripherals.allSatisfy { $0.savedID == nil })
    }

    @Test func savedEntryReattachesByFingerprint() async throws {
        let store = H.tempStore()
        let (first, firstFactory, _) = H.makeVM(store: store)
        first.startScanIfAuthorized()
        firstFactory.fake.subject.send(.sighting(H.sighting(name: "Lamp")))
        try await H.settle(first)
        first.addToDevices(try #require(first.peripherals.first).id)
        let saved = try #require(first.saved.first)

        let later = Date().addingTimeInterval(3600)
        let (vm, factory, _) = H.makeVM(store: store, now: { later })
        #expect(vm.saved.map(\.id) == [saved.id])
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp", at: later)))
        try await H.settle(vm)
        #expect(vm.peripherals.first?.savedID == saved.id)
        #expect(vm.saved.first?.lastSeenAt == later)
    }

    @Test func readDeviceInfoSetsResultAndUsesTimeout() async throws {
        let (vm, factory, _) = H.makeVM()
        let info = BLEDeviceInfo(manufacturer: "Acme", model: "Lamp 2", firmware: "1.0", batteryPercent: 80)
        factory.fake.readResult = .success(info)
        vm.startScanIfAuthorized()
        let identifier = UUID()
        factory.fake.subject.send(.sighting(H.sighting(identifier, name: "Lamp")))
        try await H.settle(vm)
        let row = try #require(vm.peripherals.first)
        await vm.readDeviceInfo(row.id)
        #expect(vm.peripheral(id: row.id)?.readState == .done)
        #expect(vm.peripheral(id: row.id)?.deviceInfo == info)
        #expect(factory.fake.readCalls == [identifier])
        #expect(factory.fake.readTimeouts == [BluetoothViewModel.readTimeout])
        #expect(BluetoothViewModel.readTimeout == .seconds(5))

        factory.fake.readResult = .failure(.timedOut)
        await vm.readDeviceInfo(row.id)
        #expect(vm.peripheral(id: row.id)?.readState == .failed(.timedOut))
    }

    @Test func readWhilePoweredOffFailsWithoutConnecting() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp")))
        try await H.settle(vm)
        let row = try #require(vm.peripherals.first)
        factory.fake.power(.poweredOff)
        await vm.readDeviceInfo(row.id)
        #expect(vm.peripheral(id: row.id)?.readState == .failed(.poweredOff))
        #expect(factory.fake.readCalls.isEmpty)
    }

    @Test func readShowsReadingWhileInFlight() async throws {
        let (vm, factory, _) = H.makeVM()
        factory.fake.readDelay = .milliseconds(100)
        factory.fake.readResult = .success(BLEDeviceInfo(manufacturer: "Acme"))
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp")))
        try await H.settle(vm)
        let row = try #require(vm.peripherals.first)
        let read = Task { await vm.readDeviceInfo(row.id) }
        try await H.waitUntil { vm.peripheral(id: row.id)?.readState == .reading }
        #expect(vm.peripheral(id: row.id)?.readState == .reading)
        await read.value
        #expect(vm.peripheral(id: row.id)?.readState == .done)
    }

    @Test func readEndsWhenSceneGoesInactive() async throws {
        let (vm, factory, _) = H.makeVM()
        // A 30 s read against a 10 s bound, so a loaded parallel run cannot blur the result.
        factory.fake.readDelay = .seconds(30)
        factory.fake.readResult = .success(BLEDeviceInfo(manufacturer: "Acme"))
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp")))
        try await H.settle(vm)
        let row = try #require(vm.peripherals.first)
        let read = Task { await vm.readDeviceInfo(row.id) }
        try await H.waitUntil { vm.peripheral(id: row.id)?.readState == .reading }
        let clock = ContinuousClock()
        let start = clock.now
        vm.scenePhaseChanged(isActive: false)
        await read.value
        #expect(clock.now - start < .seconds(10))
        #expect(vm.peripheral(id: row.id)?.readState == .failed(.timedOut))
        #expect(factory.fake.cancelledReads == 1)
    }

    @Test func readEndsWhenPowerIsLost() async throws {
        let (vm, factory, _) = H.makeVM()
        factory.fake.readDelay = .seconds(1)
        factory.fake.readResult = .success(BLEDeviceInfo(manufacturer: "Acme"))
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Lamp")))
        try await H.settle(vm)
        let row = try #require(vm.peripherals.first)
        let read = Task { await vm.readDeviceInfo(row.id) }
        try await H.waitUntil { vm.peripheral(id: row.id)?.readState == .reading }
        factory.fake.power(.poweredOff)
        await read.value
        #expect(vm.peripheral(id: row.id)?.readState == .failed(.timedOut))
        #expect(factory.fake.cancelledReads == 1)
    }

    @Test func rssi127DoesNotSortFirstOrReadNear() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized()
        let existing = UUID()
        let base = Date()
        factory.fake.subject.send(.sighting(H.sighting(existing, name: "Known", rssi: -70, at: base)))
        factory.fake.subject.send(.sighting(H.sighting(existing, name: "Known", rssi: 127, at: base + 0.1)))
        factory.fake.subject.send(.sighting(H.sighting(name: "Blank", rssi: 127, at: base + 0.2)))
        factory.fake.subject.send(.sighting(H.sighting(name: "Far", rssi: -95, at: base + 0.3)))
        try await H.settle(vm)
        #expect(vm.peripherals.map(\.displayName) == ["Known", "Far", "Blank"])
        let known = try #require(vm.peripherals.first { $0.displayName == "Known" })
        #expect(known.rssi == -70)
        #expect(known.rssiHistory.samples == [-70])
        let blank = try #require(vm.peripherals.first { $0.displayName == "Blank" })
        #expect(blank.rssi == BLEPeripheralSet.noReadingFloor)
        #expect(blank.rssiHistory.samples.isEmpty)
        #expect(blank.distance == .far)
        // The log keeps the raw value.
        #expect(vm.log.contains { $0.rssi == 127 })
    }

    @Test func logCapsAndClears() async throws {
        let (vm, factory, _) = H.makeVM()
        vm.startScanIfAuthorized()
        let identifier = UUID()
        let base = Date()
        let total = BluetoothViewModel.logCapacity + 210
        for i in 0..<total {
            factory.fake.subject.send(.sighting(H.sighting(identifier, rssi: -50 - i % 30, at: base.addingTimeInterval(Double(i) / 1000))))
        }
        try await H.settle(vm)
        #expect(vm.log.count == BluetoothViewModel.logCapacity)
        #expect(vm.log.first?.at == base.addingTimeInterval(210.0 / 1000))
        #expect(vm.logNotKept == 210)
        #expect(BLEAdvertisementLogExport.csv(vm.log, notKept: vm.logNotKept).hasSuffix(",210\r\n"))
        #expect(vm.log.last?.at == base.addingTimeInterval(Double(total - 1) / 1000))
        #expect(vm.log.allSatisfy { $0.peripheralID == vm.peripherals.first?.id })
        vm.clearLog()
        #expect(vm.log.isEmpty && vm.logNotKept == 0)
    }

    @Test func nearbyCountSkipsExpiredRows() async throws {
        let t0 = Date()
        let clock = Box(t0)
        let (vm, factory, _) = H.makeVM(now: { clock.value })
        vm.startScanIfAuthorized()
        factory.fake.subject.send(.sighting(H.sighting(name: "Old", at: t0 - 400)))
        factory.fake.subject.send(.sighting(H.sighting(name: "New", at: t0)))
        vm.stopScan(reason: .user)
        #expect(vm.nearbyCount == 1)
    }
}
