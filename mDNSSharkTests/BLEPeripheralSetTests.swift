import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@Suite("BLEPeripheralSet coalescing and lifecycle")
struct BLEPeripheralSetTests {
    let parser = BLEAdvertisementParser(companies: BLECompanyTable(text: "76\tApple, Inc."), services: BLEServiceNameTable(text: ""))
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    func fields(name: String? = nil, company: UInt16? = 0x004C, serviceData: [String: Data] = [:]) -> BLEAdvertisementFields {
        let mfg = company.map { Data([UInt8($0 & 0xFF), UInt8($0 >> 8), 0x01]) }
        return BLEAdvertisementFields(localName: name, manufacturerData: mfg, serviceData: serviceData)
    }

    func sighting(_ id: UUID, name: String? = nil, company: UInt16? = 0x004C, rssi: Int = -60, at: Date? = nil, serviceData: [String: Data] = [:]) -> BLESighting {
        BLESighting(identifier: id, fields: fields(name: name, company: company, serviceData: serviceData), rssi: rssi, at: at ?? t0)
    }

    @discardableResult
    func ingest(_ set: inout BLEPeripheralSet, _ s: BLESighting) -> UUID {
        set.ingest(s, parsed: parser.parse(s.fields)).rowID
    }

    @Test func twoUnnamedSameVendorStaySeparate() {
        var set = BLEPeripheralSet()
        ingest(&set, sighting(UUID()))
        ingest(&set, sighting(UUID()))
        #expect(set.peripherals.count == 2)
    }

    @Test func fingerprintIsNilWithoutNameOrStableID() {
        #expect(BLEFingerprint(parsed: parser.parse(BLEAdvertisementFields(manufacturerData: Data([0x4C, 0x00, 0x01])))) == nil)
    }

    // MARK: Broadcast values

    /// SwitchBot Meter: company 0x0969 with the hardware address, climate bytes in the service data.
    private func meter(_ id: UUID, address: UInt8, at: Date? = nil) -> BLESighting {
        BLESighting(identifier: id, fields: BLEAdvertisementFields(localName: "Meter", manufacturerData: Data([0x69, 0x09, 1, 2, 3, 4, 5, address]),
                                                                   serviceData: ["FD3D": Data([0x54, 0, 0x64, 5, 0x99, 0x32])]), rssi: -60, at: at ?? t0)
    }

    @Test func twoSensorsWithOneNameStayTwoRows() {
        var set = BLEPeripheralSet()
        let first = ingest(&set, meter(UUID(), address: 1))
        ingest(&set, meter(UUID(), address: 2))
        #expect(set.peripherals.count == 2)
        // The same hardware address under a new identifier is the same sensor.
        #expect(ingest(&set, meter(UUID(), address: 1, at: t0 + 30)) == first)
        #expect(set.peripherals.count == 2)
    }

    @Test func readingsStayBetweenFramesAndExpire() throws {
        var set = BLEPeripheralSet()
        let id = UUID()
        ingest(&set, meter(id, address: 1))
        #expect(set.peripherals[0].parsed.sensor?.summary == ["25.5 °C", "50%"])
        ingest(&set, sighting(id, name: "Meter", company: 0x0969, at: t0 + 60))
        #expect(set.peripherals[0].parsed.sensor?.values.count == 3)
        #expect(set.peripherals[0].kind == .smartHome)
        ingest(&set, sighting(id, name: "Meter", company: 0x0969, at: t0 + 301))
        #expect(set.peripherals[0].parsed.sensor == nil)
    }

    private func btHome(_ id: UUID, _ bytes: [UInt8], name: String? = nil, at: TimeInterval) -> BLESighting {
        sighting(id, name: name, company: nil, at: t0 + at, serviceData: ["FCD2": Data([0x40] + bytes)])
    }

    private func ruuvi(_ id: UUID, at: TimeInterval) -> BLESighting {
        let bytes: [UInt8] = [0x99, 4, 5, 0x12, 0xFC, 0x53, 0x94, 0xC3, 0x7C, 0, 4, 0xFF, 0xFC, 4, 0x0C, 0xAC, 0x36, 0x42, 0, 0xCD, 0xCB, 0xB8, 0x33, 0x4C, 0x88, 0x4F]
        return BLESighting(identifier: id, fields: BLEAdvertisementFields(manufacturerData: Data(bytes)), rssi: -60, at: t0 + at)
    }

    @Test func eachValueExpiresOnItsOwn() {
        var set = BLEPeripheralSet()
        let id = UUID()
        ingest(&set, btHome(id, [0x02, 0xC4, 0x09], at: 0))
        ingest(&set, btHome(id, [0x01, 90], at: 60))
        #expect(set.peripherals[0].parsed.sensor?.values.map(\.label) == ["Temperature", "Battery"])
        for minute in 2...6 { ingest(&set, btHome(id, [0x01, 90], at: Double(minute) * 60)) }
        #expect(set.peripherals[0].parsed.sensor?.values.map(\.label) == ["Battery"])
        // A frame with no values keeps none alive.
        for minute in 7...12 { ingest(&set, btHome(id, [0x00, UInt8(minute)], at: Double(minute) * 60)) }
        #expect(set.peripherals[0].parsed.sensor?.values.isEmpty == true)
    }

    @Test func aFrameWithoutTheProductKeepsTheTitle() {
        var set = BLEPeripheralSet()
        let id = UUID(), maker = Data([0x69, 0x09, 1, 2, 3, 4, 5, 6])
        let full = BLEAdvertisementFields(manufacturerData: maker, serviceData: ["FD3D": Data([0x54, 0, 0x64, 5, 0x99, 0x32])])
        ingest(&set, BLESighting(identifier: id, fields: full, rssi: -60, at: t0))
        #expect(set.peripherals[0].displayName == "SwitchBot Meter")
        ingest(&set, BLESighting(identifier: id, fields: BLEAdvertisementFields(manufacturerData: maker), rssi: -60, at: t0 + 1))
        #expect(set.peripherals[0].displayName == "SwitchBot Meter")
    }

    @Test func oneAddressUnderTwoIdentifiersIsOneRow() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        for (index, id) in [a, b, a, b, a].enumerated() { ingest(&set, ruuvi(id, at: Double(index) * 4)) }
        #expect(set.peripherals.count == 1)
        // The address can also arrive after another row already has it.
        var late = BLEPeripheralSet()
        ingest(&late, sighting(b, company: nil))
        ingest(&late, ruuvi(a, at: 1))
        #expect(late.peripherals.count == 2)
        ingest(&late, ruuvi(b, at: 2))
        #expect(late.peripherals.count == 1)
        #expect(late.peripherals[0].identifiers == [a, b])
    }

    @Test func absorbingARowKeepsItsReadings() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        ingest(&set, btHome(a, [0x02, 0xC4, 0x09], name: "Buds", at: 0))
        ingest(&set, sighting(b, company: nil, at: t0 + 1))
        ingest(&set, sighting(b, name: "Buds", company: nil, at: t0 + 2))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].parsed.sensor?.values.map(\.text) == ["25.00 °C"])
        #expect(set.peripherals[0].kind == .smartHome)
    }

    /// Xiaomi frame with the device's address and, when given, a temperature in tenths.
    private func xiaomi(_ id: UUID, name: String? = nil, tenths: UInt8? = nil, at: TimeInterval) -> BLESighting {
        let head: [UInt8] = [tenths == nil ? 0x10 : 0x50, 0x50, 0xAA, 0x01, 0x07, 6, 5, 4, 3, 2, 1]
        let data = Data(head + (tenths.map { [0x04, 0x10, 2, $0, 0] } ?? []))
        return sighting(id, name: name, company: nil, at: t0 + at, serviceData: ["FE95": data])
    }

    @Test func joiningByAddressKeepsTheName() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        ingest(&set, xiaomi(a, name: "Bedroom", tenths: 100, at: 0))
        ingest(&set, sighting(b, company: nil, at: t0 + 1))
        #expect(set.peripherals.count == 2)
        ingest(&set, xiaomi(b, at: 2))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].displayName == "Bedroom")
        #expect(set.peripherals[0].fingerprint != nil)
        #expect(set.peripherals[0].parsed.sensor?.values.map(\.text) == ["10.0 °C"])
    }

    @Test func joiningKeepsTheNewerValue() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        // The second row reads a temperature without sending an address.
        ingest(&set, xiaomi(a, tenths: 100, at: 0))
        ingest(&set, sighting(b, company: nil, at: t0 + 1, serviceData: ["FE95": Data([0x40, 0x50, 0xAA, 0x01, 0x07, 0x04, 0x10, 2, 50, 0])]))
        ingest(&set, xiaomi(a, tenths: 240, at: 100))
        ingest(&set, xiaomi(b, at: 101))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].parsed.sensor?.values.map(\.text) == ["24.0 °C"])
    }

    @Test func theRowLineShowsReadings() {
        #expect(BLEPeripheralRowView.detailLine(company: nil, typeLabel: "Smart Home", readings: ["25.00 °C", "50.55%"], rssi: -61, distance: "Mid", lastSeenSeconds: nil)
            == "Smart Home · 25.00 °C · 50.55% · -61 dBm · Mid")
    }

    @Test func sameIdentifierUpdatesRow() {
        var set = BLEPeripheralSet()
        let id = UUID()
        ingest(&set, sighting(id, rssi: -60))
        ingest(&set, sighting(id, rssi: -70, at: t0 + 5))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].rssi == -70)
        #expect(set.peripherals[0].rssiHistory.samples == [-60, -70])
        #expect(set.peripherals[0].identifiers.count == 1)
    }

    @Test func rotatedIdentifierWithUniqueNameCoalesces() {
        var set = BLEPeripheralSet()
        ingest(&set, sighting(UUID(), name: "Sonos Roam"))
        ingest(&set, sighting(UUID(), name: "Sonos Roam", at: t0 + 30))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].identifiers.count == 2)
        #expect(set.peripherals[0].firstSeen == t0)
        #expect(set.peripherals[0].lastSeen == t0 + 30)
    }

    @Test func sameNameWithAndWithoutCompanyIsOneRowAndStaysOneWhenBothAreHeard() {
        var set = BLEPeripheralSet()
        let withCompany = UUID(), withoutCompany = UUID()
        ingest(&set, sighting(withCompany, name: "LE-Bose", company: 0x004C, at: t0))
        ingest(&set, sighting(withoutCompany, name: "LE-Bose", company: nil, at: t0 + 1))
        for i in 0..<4 {
            ingest(&set, sighting(withCompany, name: "LE-Bose", company: 0x004C, at: t0 + 3 + Double(i)))
            ingest(&set, sighting(withoutCompany, name: "LE-Bose", company: nil, at: t0 + 3.5 + Double(i)))
        }
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].identifiers == [withCompany, withoutCompany])
    }

    @Test func namelessRowsGetATitleFromFramesNotUnnamed() {
        var set = BLEPeripheralSet()
        let tile = UUID(), plain = UUID(), apple = UUID()
        ingest(&set, sighting(tile, company: nil, serviceData: ["FEED": Data([0x02, 0x00])]))
        ingest(&set, sighting(plain, company: nil))
        let appleFields = BLEAdvertisementFields(txPower: 12, isConnectable: true)
        set.ingest(BLESighting(identifier: apple, fields: appleFields, rssi: -70, at: t0), parsed: parser.parse(appleFields))
        let titles = Dictionary(uniqueKeysWithValues: set.peripherals.map { ($0.identifiers.first!, $0.displayName) })
        #expect(titles[tile] == "Tile tracker")
        #expect(titles[apple] == "Possibly Apple device")
        #expect(titles[plain]?.hasPrefix("Bluetooth device") == true)
    }

    @Test func readAppleModelTitlesTheRowAndTypesIt() {
        var set = BLEPeripheralSet()
        let id = UUID()
        let row = ingest(&set, sighting(id, company: nil))
        set.update(row) { $0.deviceInfo = BLEDeviceInfo(manufacturer: "Apple Inc.", model: "iPhone14,3", firmware: nil, batteryPercent: nil) }
        let p = set.peripherals[0]
        #expect(p.displayName == "iPhone 13 Pro Max")
        #expect(p.kind == .phone)
    }

    @Test func heartRateMeasurementDecodesEightAndSixteenBitValues() {
        #expect(CoreBluetoothCentral.heartRate(from: Data([0x00, 72])) == 72)
        #expect(CoreBluetoothCentral.heartRate(from: Data([0x01, 0x2C, 0x01])) == 300)
        #expect(CoreBluetoothCentral.heartRate(from: Data([0x01, 0x2C])) == nil)
        var info = BLEDeviceInfo()
        CoreBluetoothCentral.apply(Data([0x00, 0]), characteristic: "2A37", to: &info)
        #expect(info.heartRateBPM == nil)
        CoreBluetoothCentral.apply(Data([0x00, 64]), characteristic: "2A37", to: &info)
        #expect(info.heartRateBPM == 64)
    }

    @Test func bundledTablesLabelXiaomiHomeAssistantAndAirPodsFrames() {
        let xiaomi = BLEAdvertisementFields(serviceData: ["FE95": Data([0x30, 0x58, 0xAA, 0x01, 0x00])])
        #expect(parser.parse(xiaomi).hint?.label.hasPrefix("Xiaomi") == true)
        #expect(parser.parse(xiaomi).kind == .smartHome)

        let thermoBeacon = BLEAdvertisementFields(manufacturerData: Data([0x10, 0x00, 0x00, 0x01]), serviceUUIDs: ["FFF0"])
        #expect(parser.parse(thermoBeacon).hint?.label == "ThermoBeacon sensor")

        #expect(AppleContinuity.proximityPairingModelHint(Data([0x01, 0x14, 0x20])) == "AirPods Pro (2nd generation)")
    }

    @Test func ambiguousNameDoesNotCoalesce() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        ingest(&set, sighting(a, name: "Foo"))
        ingest(&set, sighting(b, name: "Bar"))
        ingest(&set, sighting(b, name: "Foo"))
        #expect(set.peripherals.count == 2)
        ingest(&set, sighting(UUID(), name: "Unnamed Speaker"))
        ingest(&set, sighting(UUID(), name: "Foo"))
        #expect(set.peripherals.count == 4)
    }

    @Test func matterIDCoalescesEvenWithoutName() {
        var set = BLEPeripheralSet()
        let matter = ["FFF6": Data([0x00, 0x01, 0x00, 0x34, 0x12, 0x78, 0x56, 0x00])]
        ingest(&set, sighting(UUID(), company: nil, serviceData: matter))
        ingest(&set, sighting(UUID(), company: nil, serviceData: matter))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].identifiers.count == 2)
    }

    // MARK: No duplicates: rotation coalesces, simultaneous advertisers split

    func matterData(discriminator: UInt8) -> [String: Data] {
        ["FFF6": Data([0x00, discriminator, 0x00, 0x34, 0x12, 0x78, 0x56, 0x00])]
    }

    @Test func rotationAtSameInstantIsOneRow() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        ingest(&set, sighting(a, name: "Roam", at: t0))
        ingest(&set, sighting(b, name: "Roam", at: t0))
        for i in 1...10 { ingest(&set, sighting(b, name: "Roam", at: t0 + Double(i))) }
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].identifiers == [a, b])
        #expect(set.peripherals[0].firstSeen == t0)
    }

    @Test func interleavedSameNameDevicesStayTwoRows() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        ingest(&set, sighting(a, name: "Roam", at: t0))
        ingest(&set, sighting(b, name: "Roam", at: t0))
        let split = set.ingest(sighting(a, name: "Roam", at: t0 + 3), parsed: parser.parse(fields(name: "Roam")))
        #expect(split.splitOff?.identifier == b)
        ingest(&set, sighting(b, name: "Roam", at: t0 + 3.5))
        #expect(set.peripherals.count == 2)
        for i in 0..<20 {
            ingest(&set, sighting(i.isMultiple(of: 2) ? a : b, name: "Roam", at: t0 + 4 + Double(i) * 0.5))
            #expect(set.peripherals.count == 2)
        }
        #expect(Set(set.peripherals.map(\.identifiers)) == [[a], [b]])
        #expect(set.reconcileQuietRows(now: t0 + 20).isEmpty)
        #expect(set.peripherals.count == 2)
    }

    @Test func stragglerWithinGraceStaysOneRow() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        ingest(&set, sighting(a, name: "Roam", at: t0))
        ingest(&set, sighting(b, name: "Roam", at: t0 + 30))
        ingest(&set, sighting(a, name: "Roam", at: t0 + 31))
        ingest(&set, sighting(b, name: "Roam", at: t0 + 35))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].identifiers == [a, b])
    }

    @Test func namelessFirstReportThenNamedIsAbsorbed() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        let original = ingest(&set, sighting(a, name: "Lamp", at: t0))
        ingest(&set, sighting(b, at: t0 + 30))
        #expect(set.peripherals.count == 2)
        let result = set.ingest(sighting(b, name: "Lamp", at: t0 + 30.5), parsed: parser.parse(fields(name: "Lamp")))
        #expect(result.rowID == original)
        #expect(result.absorbed != nil && result.absorbed != original)
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].id == original)
        #expect(set.peripherals[0].firstSeen == t0)
        #expect(set.peripherals[0].identifiers == [a, b])
        #expect(set.peripherals[0].lastSeen == t0 + 30.5)
    }

    @Test func absorbKeepsADonorReadRunning() {
        var set = BLEPeripheralSet()
        let b = UUID()
        let original = ingest(&set, sighting(UUID(), name: "Lamp", at: t0))
        let donor = ingest(&set, sighting(b, at: t0 + 30))
        set.update(donor) { $0.readState = .reading }
        ingest(&set, sighting(b, name: "Lamp", at: t0 + 30.5))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals.first { $0.id == original }?.readState == .reading)
    }

    @Test func rotateWhileSavedKeepsSavedIDOnOneRow() {
        for nameless in [false, true] {
            var set = BLEPeripheralSet()
            let savedID = UUID()
            let row = ingest(&set, sighting(UUID(), name: "Lamp", at: t0))
            set.setSavedID(savedID, for: row)
            let b = UUID()
            if nameless { ingest(&set, sighting(b, at: t0 + 40)) }
            ingest(&set, sighting(b, name: "Lamp", at: t0 + 41))
            ingest(&set, sighting(b, name: "Lamp", at: t0 + 45))
            #expect(set.peripherals.count == 1, "nameless \(nameless)")
            #expect(set.peripherals.filter { $0.savedID == savedID }.count == 1, "nameless \(nameless)")
            #expect(set.peripherals[0].id == row)
        }
    }

    @Test func quietRowAbsorbsSuccessorBornAfterIt() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID(), c = UUID(), savedID = UUID()
        let rowA = ingest(&set, sighting(a, name: "Roam", at: t0))
        ingest(&set, sighting(b, name: "Roam", at: t0))
        ingest(&set, sighting(a, name: "Roam", at: t0 + 3))
        set.setSavedID(savedID, for: rowA)
        #expect(set.peripherals.count == 2)
        // A rotates to C while B keeps advertising: two rows share the name, so C cannot be placed yet.
        let rowC = ingest(&set, sighting(c, name: "Roam", at: t0 + 3.2))
        #expect(set.peripherals.count == 3)
        for i in 0...12 {
            ingest(&set, sighting(b, name: "Roam", at: t0 + 4 + Double(i)))
            ingest(&set, sighting(c, name: "Roam", at: t0 + 4.5 + Double(i)))
        }
        #expect(set.reconcileQuietRows(now: t0 + 12).isEmpty)
        #expect(set.peripherals.count == 3)
        let folded = set.reconcileQuietRows(now: t0 + 16.6)
        #expect(folded == [rowC: rowA])
        #expect(set.peripherals.count == 2)
        let survivor = set.peripherals.first { $0.id == rowA }
        #expect(survivor?.savedID == savedID)
        #expect(survivor?.identifiers == [a, c])
        #expect(survivor?.firstSeen == t0)
        #expect(survivor?.lastSeen == t0 + 16.5)
    }

    @Test func quietRowNeverFoldsARowBornBeforeItWentSilent() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        ingest(&set, sighting(a, name: "Roam", at: t0))
        ingest(&set, sighting(b, name: "Roam", at: t0))
        ingest(&set, sighting(a, name: "Roam", at: t0 + 3))
        for i in 0...20 { ingest(&set, sighting(b, name: "Roam", at: t0 + 4 + Double(i))) }
        #expect(set.reconcileQuietRows(now: t0 + 25).isEmpty)
        #expect(set.peripherals.count == 2)
    }

    @Test func nameIsKeptWhenALaterSightingHasNone() {
        var set = BLEPeripheralSet()
        let a = UUID()
        ingest(&set, sighting(a, name: "Lamp", at: t0))
        ingest(&set, sighting(a, at: t0 + 1))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].displayName == "Lamp")
        #expect(set.peripherals[0].fields.localName == "Lamp")
        #expect(set.peripherals[0].fingerprint == BLEFingerprint(key: .name("Lamp", companyID: 0x004C)))
    }

    @Test func matterSameIDsDifferentDiscriminatorStayTwoRows() {
        var set = BLEPeripheralSet()
        ingest(&set, sighting(UUID(), company: nil, serviceData: matterData(discriminator: 0x01)))
        ingest(&set, sighting(UUID(), company: nil, serviceData: matterData(discriminator: 0x02)))
        #expect(set.peripherals.count == 2)
    }

    // MARK: Sticky fingerprint

    let fastPairModel = ["FE2C": Data([0x2A, 0x41, 0x0B])]
    /// An account-key frame: not 3 bytes, so it carries no model ID.
    let fastPairAccountKey = ["FE2C": Data([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])]

    @Test func accountKeyFrameDoesNotMoveARowsFingerprint() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID(), savedID = UUID()
        let rowA = ingest(&set, sighting(a, company: nil, at: t0, serviceData: fastPairModel))
        ingest(&set, sighting(b, company: nil, at: t0, serviceData: fastPairModel))
        ingest(&set, sighting(a, company: nil, at: t0 + 3, serviceData: fastPairModel))
        set.setSavedID(savedID, for: rowA)
        #expect(set.peripherals.count == 2)
        let fingerprint = set.peripherals.first { $0.id == rowA }?.fingerprint
        ingest(&set, sighting(a, company: nil, at: t0 + 4, serviceData: fastPairAccountKey))
        #expect(set.peripherals.first { $0.id == rowA }?.fingerprint == fingerprint)
        ingest(&set, sighting(b, company: nil, at: t0 + 4.5, serviceData: fastPairModel))
        ingest(&set, sighting(a, company: nil, at: t0 + 5, serviceData: fastPairModel))
        #expect(set.peripherals.count == 2)
        #expect(set.peripherals.first { $0.id == rowA }?.savedID == savedID)
        #expect(set.peripherals.filter { $0.savedID == savedID }.count == 1)
    }

    @Test func rotationCoalescesWhenOnlyTheEarlierFramesCarriedTheModel() {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        ingest(&set, sighting(a, company: nil, at: t0, serviceData: fastPairModel))
        ingest(&set, sighting(a, company: nil, at: t0 + 1, serviceData: fastPairAccountKey))
        ingest(&set, sighting(b, company: nil, at: t0 + 30, serviceData: fastPairModel))
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].identifiers == [a, b])
    }

    @Test func manufacturerDataInSomeFramesKeepsOneFingerprint() {
        var set = BLEPeripheralSet()
        let a = UUID()
        ingest(&set, sighting(a, name: "Lamp", at: t0))
        let fingerprint = set.peripherals[0].fingerprint
        ingest(&set, sighting(a, name: "Lamp", company: nil, at: t0 + 1))
        #expect(set.peripherals[0].fingerprint == fingerprint)
        #expect(set.peripherals[0].parsed.companyName == "Apple, Inc.")
        ingest(&set, sighting(UUID(), name: "Lamp", at: t0 + 30))
        #expect(set.peripherals.count == 1)
    }

    /// A small seeded generator so the property tests are repeatable.
    struct LCG {
        var state: UInt64
        mutating func next(_ range: ClosedRange<Double>) -> Double {
            state = state &* 6364136223846793005 &+ 1442695040888963407
            let unit = Double(state >> 11) / Double(1 << 53)
            return range.lowerBound + unit * (range.upperBound - range.lowerBound)
        }
    }

    @Test func propertySimultaneousSameNameAdvertisersAreTwoRows() {
        for seed in UInt64(1)...40 {
            var rng = LCG(state: seed)
            var set = BLEPeripheralSet()
            let a = UUID(), b = UUID()
            var nextA = t0 + rng.next(0...1), nextB = t0 + rng.next(0...1)
            let end = t0 + 40
            while min(nextA, nextB) < end {
                if nextA <= nextB {
                    ingest(&set, sighting(a, name: "Roam", at: nextA))
                    nextA += rng.next(0.1...1.5)
                } else {
                    ingest(&set, sighting(b, name: "Roam", at: nextB))
                    nextB += rng.next(0.1...1.5)
                }
                _ = set.reconcileQuietRows(now: min(nextA, nextB))
            }
            #expect(set.peripherals.count == 2, "seed \(seed)")
            #expect(Set(set.peripherals.map(\.identifiers)) == [[a], [b]], "seed \(seed)")
        }
    }

    @Test func propertyRotationIsOneRow() {
        for seed in UInt64(1)...40 {
            var rng = LCG(state: seed)
            var set = BLEPeripheralSet()
            let savedID = UUID()
            var identifier = UUID()
            var at = t0
            var rotateAt = t0 + rng.next(5...60)
            var all: Set<UUID> = [identifier]
            let first = ingest(&set, sighting(identifier, name: "Roam", at: at))
            set.setSavedID(savedID, for: first)
            var lastNamed = true
            while at < t0 + 300 {
                at += rng.next(0.1...1.5)
                if at >= rotateAt {
                    identifier = UUID()
                    all.insert(identifier)
                    // Some rotations leave a short silence; some switch at once.
                    at += rng.next(0...1) < 0.5 ? 0 : rng.next(0...20)
                    rotateAt = at + rng.next(5...60)
                }
                // An advertisement without its scan response has no name; the next one carries it.
                let named = !lastNamed || rng.next(0...1) >= 0.2
                lastNamed = named
                ingest(&set, sighting(identifier, name: named ? "Roam" : nil, at: at))
                _ = set.reconcileQuietRows(now: at)
                if named { #expect(set.peripherals.count == 1, "seed \(seed)") }
            }
            // The loop can end on a nameless first report; the named one that follows completes the row.
            ingest(&set, sighting(identifier, name: "Roam", at: at + 0.5))
            #expect(set.peripherals.count == 1, "seed \(seed)")
            #expect(set.peripherals.first?.identifiers == all, "seed \(seed)")
            #expect(set.peripherals.first?.savedID == savedID, "seed \(seed)")
        }
    }

    // MARK: Elements kept from frame to frame

    private func frame(_ id: UUID, at: TimeInterval, _ fields: BLEAdvertisementFields) -> BLESighting {
        BLESighting(identifier: id, fields: fields, rssi: -60, at: t0 + at)
    }

    private func roam(_ id: UUID, _ service: String, at: TimeInterval) -> BLESighting {
        frame(id, at: at, BLEAdvertisementFields(localName: "Roam", serviceUUIDs: [service]))
    }

    @Test func typeAndServicesStayWhenTheNextFrameHasNone() {
        var set = BLEPeripheralSet()
        let id = UUID()
        ingest(&set, frame(id, at: 0, BLEAdvertisementFields(serviceUUIDs: ["1812"])))
        for at in [1.0, 119] {
            ingest(&set, frame(id, at: at, BLEAdvertisementFields()))
            #expect(set.peripherals[0].kind == .inputDevice && set.peripherals[0].parsed.serviceUUIDs == ["1812"])
        }
    }

    @Test func equalServicesNeverJoinRows() {
        var set = BLEPeripheralSet()
        let fields = BLEAdvertisementFields(serviceUUIDs: ["180F"], serviceData: ["FE95": Data([0x10, 0x20, 1, 2, 3])])
        ingest(&set, frame(UUID(), at: 0, fields))
        ingest(&set, frame(UUID(), at: 1, fields))
        #expect(set.peripherals.count == 2)
        #expect(set.reconcileQuietRows(now: t0 + 60).isEmpty && set.peripherals.count == 2)
    }

    @Test func aSplitGivesEachDeviceItsOwnServices() throws {
        var set = BLEPeripheralSet()
        let a = UUID(), b = UUID()
        ingest(&set, roam(a, "180F", at: 0))
        ingest(&set, roam(b, "1812", at: 0.5))
        #expect(set.peripherals.map(\.parsed.serviceUUIDs) == [["180F", "1812"]])
        ingest(&set, roam(a, "180F", at: 3.5))
        let first = try #require(set.peripherals.first { $0.identifiers == [a] }), second = try #require(set.peripherals.first { $0.identifiers == [b] })
        #expect(first.parsed.serviceUUIDs == ["180F"] && second.parsed.serviceUUIDs == ["1812"])
        #expect(first.fields.serviceUUIDs == ["180F"] && second.fields.serviceUUIDs == ["1812"])
        #expect(first.kind == .unknown && second.kind == .inputDevice)
    }

    @Test func threeSplitsInARowLeaveFourDevices() {
        var set = BLEPeripheralSet()
        let all = [(UUID(), "180F"), (UUID(), "1812"), (UUID(), "180D"), (UUID(), "180A")]
        for (index, one) in all.enumerated() { ingest(&set, roam(one.0, one.1, at: Double(index) * 3)) }
        #expect(set.peripherals.count == 1)
        for index in 4...6 { ingest(&set, roam(all[0].0, "180F", at: Double(index) * 3)) }
        #expect(set.peripherals.count == 4)
        for (id, service) in all { #expect(set.peripherals.first { $0.identifiers == [id] }?.parsed.serviceUUIDs == [service]) }
    }

    @Test func manyIdentifiersShareOneStore() {
        var set = BLEPeripheralSet()
        for index in 0..<2_000 { ingest(&set, roam(UUID(), "180F", at: Double(index) * 0.01)) }
        #expect(set.peripherals.count == 1 && set.peripherals[0].heard.count == 2_000)
        var merged = BLEHeardElements()
        for store in set.peripherals[0].heard.values { merged.merge(store) }
        #expect(set.peripherals[0].allHeard == merged)
    }

    @Test func aNewIdentifierKeepsTheServicesOfTheRow() {
        var set = BLEPeripheralSet()
        ingest(&set, roam(UUID(), "180F", at: 0))
        ingest(&set, frame(UUID(), at: 30, BLEAdvertisementFields(localName: "Roam")))
        #expect(set.peripherals.count == 1 && set.peripherals[0].parsed.serviceUUIDs == ["180F"])
    }

    @Test func everyCompanyIsKeptAndJoins() {
        var set = BLEPeripheralSet()
        let a = UUID()
        ingest(&set, sighting(a, name: "Lamp", company: 0x004C))
        ingest(&set, sighting(a, name: "Lamp", company: 0x0075, at: t0 + 1))
        #expect(set.peripherals[0].parsed.companies.map(\.id) == [0x004C, 0x0075] && set.peripherals[0].parsed.companyID == 0x004C)
        ingest(&set, sighting(UUID(), name: "Lamp", company: 0x0075, at: t0 + 30))
        #expect(set.peripherals.count == 1)
        ingest(&set, sighting(UUID(), name: "Lamp", company: 0x0999, at: t0 + 31))
        #expect(set.peripherals.count == 2)
    }

    @Test func aButtonPressDoesNotComeBack() {
        var set = BLEPeripheralSet()
        let id = UUID()
        func labels() -> [String] { set.peripherals[0].parsed.sensor?.values.map(\.label) ?? [] }
        ingest(&set, btHome(id, [0x3A, 0x01], at: 0))
        for at in [60.0, 120, 180, 240, 299] {
            ingest(&set, frame(id, at: at, BLEAdvertisementFields(txPower: 4)))
            #expect(labels() == ["Button"])
        }
        ingest(&set, frame(id, at: 301, BLEAdvertisementFields(txPower: 4)))
        ingest(&set, frame(id, at: 302, BLEAdvertisementFields(txPower: 8)))
        #expect(labels().isEmpty)
        ingest(&set, btHome(id, [0x3A, 0x01], at: 303))
        #expect(labels() == ["Button"])
    }

    @Test func lifecycleThresholds() {
        #expect(BLELifecycle.of(lastSeen: t0, now: t0 + 59, markedStale: false) == .live)
        #expect(BLELifecycle.of(lastSeen: t0, now: t0 + 60, markedStale: false) == .dim)
        #expect(BLELifecycle.of(lastSeen: t0, now: t0 + 119, markedStale: false) == .dim)
        #expect(BLELifecycle.of(lastSeen: t0, now: t0 + 120, markedStale: false) == .expired)
        #expect(BLELifecycle.of(lastSeen: t0, now: t0, markedStale: true) == .dim)
    }

    @Test func pruneKeepsSavedRows() {
        var set = BLEPeripheralSet()
        let keep = ingest(&set, sighting(UUID()))
        let drop = ingest(&set, sighting(UUID()))
        set.setSavedID(UUID(), for: keep)
        let removed = set.pruneExpired(now: t0 + 400)
        #expect(removed == [drop])
        #expect(set.peripherals.count == 1)
        #expect(set.peripherals[0].id == keep)
    }

    @Test func shiftAgingPausesAgingAndKeepsLastSeen() {
        var set = BLEPeripheralSet()
        ingest(&set, sighting(UUID()))
        set.shiftAging(by: 100)
        #expect(set.peripherals[0].lifecycle(now: t0 + 150) == .live)
        #expect(set.peripherals[0].lastSeen == t0)
    }

    @Test func historyKeeps120ReadingsAndCountsTheRest() {
        var ring = RSSIRingBuffer()
        for i in 0..<130 { ring.append(i) }
        #expect(ring.samples.count == 120 && ring.samples.first == 10 && ring.total == 130)
    }

    @Test func sortingUsesTheLast32Readings() {
        var set = BLEPeripheralSet()
        let id = UUID()
        for i in 0..<120 { ingest(&set, sighting(id, rssi: i < 88 ? -90 : -50, at: t0 + Double(i))) }
        #expect(set.peripherals[0].smoothedRSSI == -50)
    }

    @Test func distanceBuckets() {
        #expect(BLEDistance.from(rssi: -60) == .near)
        #expect(BLEDistance.from(rssi: -61) == .mid)
        #expect(BLEDistance.from(rssi: -80) == .mid)
        #expect(BLEDistance.from(rssi: -81) == .far)
    }

    @Test func kindMapsOntoDeviceTypeOrFallsBack() {
        #expect(BLEKind.earbuds.deviceType == .audio)
        #expect(BLEKind.tracker.deviceType == nil)
        #expect(DeviceType.printer.symbol == "printer")
        #expect(DeviceType.unknown.symbol == "network")
    }
}
