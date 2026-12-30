// mDNSSharkTests/LANEditTests.swift
import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@MainActor
@Suite("LAN inventory editing")
struct LANEditTests {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let net = LANNetwork(subnet: "192.168.1.0/24")

    private func dir() -> URL {
        FileManager.default.temporaryDirectory.appendingPathComponent("lan-edit-\(UUID().uuidString)")
    }

    private func inventory(_ dir: URL) -> LANInventory {
        LANInventory(store: LANInventoryStore(fileURL: dir.appendingPathComponent("devices.json")), debounce: .seconds(60), defaults: .isolated())
    }

    private func obs(_ ip: String, host: String? = nil, name: String? = nil, own: Bool = false, row: UUID = UUID()) -> LANObservation {
        LANObservation(rowID: row, name: name, ip: ip, ipv4s: [ip], hostNames: host.map { [$0] } ?? [],
                       settled: true, answered: true, seenAt: t0, isOwnPhone: own)
    }

    private func ok(_ r: Result<Void, LANEditError>) -> Bool {
        if case .success = r { return true }
        return false
    }

    private func failure(_ r: Result<Void, LANEditError>) -> LANEditError? {
        if case .failure(let e) = r { return e }
        return nil
    }

    private func input(_ o: LANObservation...) -> LANScanInput {
        LANScanInput(observations: o, network: net, macsHidden: false)
    }

    // MARK: records

    @Test func renameCreatesRecordOnce() {
        let inv = inventory(dir())
        let o = obs("192.168.1.30", host: "tv.local")
        #expect(ok(inv.save(LANEdit(name: "Den TV"), forRow: o.rowID, input: input(o))))
        #expect(inv.records.count == 1)
        #expect(ok(inv.save(LANEdit(name: "Living room TV"), forRow: o.rowID, input: input(o))))
        #expect(inv.records.count == 1)
        #expect(inv.records.first?.userName == "Living room TV")
        #expect(inv.bindings[o.rowID] == .record(inv.records[0].id))
    }

    @Test func emptyEditOfUnsavedRowCreatesNothing() {
        let inv = inventory(dir())
        let o = obs("192.168.1.30", host: "tv.local")
        #expect(ok(inv.save(LANEdit(), forRow: o.rowID, input: input(o))))
        #expect(inv.records.isEmpty)
    }

    @Test func iconOnlyEditCountsAsEdited() {
        let inv = inventory(dir())
        let o = obs("192.168.1.30", host: "tv.local")
        inv.save(LANEdit(icon: "tv"), forRow: o.rowID, input: input(o))
        #expect(inv.records.first?.isEdited == true)
        #expect(inv.records.first?.icon == "tv")
    }

    @Test func scanNeverOverwritesUserFields() {
        let inv = inventory(dir())
        let o = obs("192.168.1.30", host: "tv.local", name: "tv")
        inv.save(LANEdit(name: "Den TV", icon: "tv", notes: "behind the couch"), forRow: o.rowID, input: input(o))
        var later = o
        later.name = "Renamed By Network"
        later.type = "printer"
        later.manufacturer = "Acme"
        inv.scanDidFinish(input(later))
        let r = inv.records[0]
        #expect(inv.records.count == 1)
        #expect(r.userName == "Den TV" && r.icon == "tv" && r.notes == "behind the couch")
        #expect(r.lastObserved.name == "Renamed By Network")
    }

    @Test func editsSurviveReload() {
        let d = dir()
        let o = obs("192.168.1.30", host: "tv.local")
        inventory(d).save(LANEdit(name: "Den TV", notes: "n"), forRow: o.rowID, input: input(o))
        let again = inventory(d)
        #expect(again.records.first?.userName == "Den TV" && again.records.first?.notes == "n")
    }

    // MARK: overlay

    @Test func overlayKeepsRawHostname() throws {
        let inv = inventory(dir())
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        let rows = [LANFixture.bonjour("192.168.1.30", host: "tv.local.")]
        f.vm.scanner.devices = rows
        f.vm.apply(raw: rows)
        f.settle("192.168.1.30")
        let row = try #require(f.vm.devices.first { $0.ipAddress == "192.168.1.30" })
        let raw = row.hostname
        #expect(ok(inv.save(LANEdit(name: "Den TV"), forRow: row.id)))
        let after = try #require(f.vm.devices.first { $0.id == row.id })
        #expect(after.hostname == raw)
        #expect(after.shownName == "Den TV")
        #expect(after.saved?.name == "Den TV")
    }

    @Test func addressEntryNameIsQualified() {
        let inv = inventory(dir())
        let o = obs("192.168.1.40")
        inv.save(LANEdit(name: "Mystery box"), forRow: o.rowID, input: input(o))
        #expect(inv.records.first?.isAddressEntry == true)
        guard case .saved(let saved) = inv.overlay(forRow: o.rowID) else { Issue.record("no overlay"); return }
        #expect(saved.displayName == "Mystery box (by address)")
        var row = DiscoveredDevice(hostname: "192.168.1.40", ipAddress: "192.168.1.40")
        row.saved = saved
        #expect(row.shownName == "Mystery box (by address)")
        #expect(row.hostname == "192.168.1.40")
    }

    @Test func identifiedRecordNameNotShownOnIPOnlyRow() {
        let inv = inventory(dir())
        let tv = obs("192.168.1.30", host: "tv.local")
        inv.save(LANEdit(name: "Den TV"), forRow: tv.rowID, input: input(tv))
        let ipOnly = obs("192.168.1.30")
        inv.scanDidFinish(input(ipOnly))
        #expect(inv.bindings[ipOnly.rowID] == .held(inv.records[0].id))
        #expect(inv.overlay(forRow: ipOnly.rowID) == .none)
        #expect(inv.editAvailability(forRow: ipOnly.rowID) != .available)
    }

    @Test func heldRowKeepsNameDuringRescan() throws {
        let inv = inventory(dir())
        let f = LANFixture()
        inv.connect(to: f.vm, requiresGrant: { false })
        let rows = [LANFixture.bonjour("192.168.1.30", host: "tv.local.")]
        f.vm.scanner.devices = rows
        f.vm.apply(raw: rows)
        f.settle("192.168.1.30")
        let id = try #require(f.vm.devices.first { $0.ipAddress == "192.168.1.30" }).id
        inv.save(LANEdit(name: "Den TV"), forRow: id)
        // A rescan carries the row until it is found again, and an unseen binding changes nothing.
        f.vm.resetForNewScan()
        f.vm.apply(raw: [])
        #expect(f.vm.devices.first { $0.id == id }?.saved?.name == "Den TV")
        // A row the inventory never decided keeps what it showed.
        f.vm.savedResolver = { _ in .undecided }
        f.vm.apply(raw: [])
        #expect(f.vm.devices.first { $0.id == id }?.saved?.name == "Den TV")
    }

    @Test func unsettledUnmatchedRowKeepsPreviousBinding() {
        let inv = inventory(dir())
        let o = obs("192.168.1.30", host: "tv.local")
        inv.save(LANEdit(name: "Den TV"), forRow: o.rowID, input: input(o))
        let previous = inv.bindings[o.rowID]
        var unsettled = o
        unsettled.hostNames = []
        unsettled.ip = "192.168.1.99"
        unsettled.ipv4s = ["192.168.1.99"]
        unsettled.settled = false
        inv.scanDidFinish(input(unsettled))
        #expect(previous != nil)
        #expect(inv.bindings[o.rowID] == previous)
    }

    // MARK: forget and delete all

    @Test func forgetSurvivesLateRewrite() {
        let d = dir()
        let inv = inventory(d)
        let o = obs("192.168.1.30", host: "tv.local")
        inv.save(LANEdit(name: "Den TV"), forRow: o.rowID, input: input(o))
        let id = inv.records[0].id
        #expect(inv.forget(recordID: id))
        #expect(inv.records.isEmpty)
        #expect(inv.overlay(forRow: o.rowID) == .none)
        inv.scanDidFinish(input(o))
        #expect(inv.records.isEmpty)
        #expect(inventory(d).records.isEmpty)
        inv.noteScanStarted()
        inv.scanDidFinish(input(o))
        #expect(inv.records.count == 1)
        #expect(inv.records[0].userName == nil)
    }

    @Test func forgetMidScanStillWritesOtherDevices() {
        let inv = inventory(dir())
        let tv = obs("192.168.1.30", host: "tv.local")
        inv.save(LANEdit(name: "Den TV"), forRow: tv.rowID, input: input(tv))
        #expect(inv.forget(recordID: inv.records[0].id))
        let lamp = obs("192.168.1.31", host: "lamp.local")
        inv.scanDidFinish(input(tv, lamp))
        #expect(inv.records.count == 1)
        #expect(inv.records[0].identifiers.contains { $0.value == "lamp.local" })
        #expect(inv.overlay(forRow: tv.rowID) == .none)
        inv.noteScanStarted()
        inv.scanDidFinish(input(tv, lamp))
        #expect(inv.records.count == 2)
    }

    @Test func sharedMACDoesNotBindEditToAnotherDevicesRecord() {
        let inv = inventory(dir())
        let mac = "a4:77:33:00:00:01"
        var first = obs("192.168.1.30", host: "a.local")
        first.macs = [mac]
        inv.save(LANEdit(name: "A"), forRow: first.rowID, input: input(first))
        var b = obs("192.168.1.31", host: "b.local")
        b.macs = [mac]
        var a2 = first
        a2.rowID = UUID()
        let both = input(a2, b)
        #expect(ok(inv.save(LANEdit(name: "B"), forRow: b.rowID, input: both)))
        #expect(inv.records.count == 2)
        #expect(inv.records.first { $0.userName == "A" }?.identifiers.contains { $0.value == "a.local" } == true)
        #expect(inv.records.first { $0.userName == "B" }?.identifiers.contains { $0.value == "b.local" } == true)
    }

    @Test func createdRecordHasMatchKind() {
        let inv = inventory(dir())
        let o = obs("192.168.1.30", host: "tv.local")
        inv.save(LANEdit(name: "Den TV"), forRow: o.rowID, input: input(o))
        #expect(inv.matchedBy[o.rowID] == .host)
    }

    @Test func deleteAllRemovesFileAndAsideCopies() throws {
        let d = dir()
        let inv = inventory(d)
        let o = obs("192.168.1.30", host: "tv.local")
        inv.save(LANEdit(name: "Den TV"), forRow: o.rowID, input: input(o))
        let aside = d.appendingPathComponent("devices.corrupt-20260101T000000Z.json")
        let other = d.appendingPathComponent("keep.txt")
        try Data("x".utf8).write(to: aside)
        try Data("x".utf8).write(to: other)
        #expect(inv.deleteAll() == .done)
        let fm = FileManager.default
        #expect(!fm.fileExists(atPath: d.appendingPathComponent("devices.json").path))
        #expect(!fm.fileExists(atPath: aside.path))
        #expect(fm.fileExists(atPath: other.path))
        #expect(inv.records.isEmpty)
        #expect(inv.overlay(forRow: o.rowID) == .none)
        inv.scanDidFinish(input(o))
        #expect(inv.records.isEmpty)
        #expect(inventory(d).records.isEmpty)
    }

    // MARK: availability

    @Test func unwritableStoreDisablesEdit() throws {
        let d = dir()
        try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
        try Data(#"{"schema": 99, "devices": []}"#.utf8).write(to: d.appendingPathComponent("devices.json"))
        let inv = inventory(d)
        #expect(!inv.isWritable)
        let o = obs("192.168.1.30", host: "tv.local")
        guard case .disabled(let reason) = inv.editAvailability(forRow: o.rowID) else { Issue.record("not disabled"); return }
        #expect(!reason.isEmpty)
        #expect(failure(inv.save(LANEdit(name: "x"), forRow: o.rowID, input: input(o))) == .disabled(reason))
        #expect(inv.records.isEmpty)
    }

    @Test func ambiguousBindingDisablesEdit() {
        let inv = inventory(dir())
        let net = self.net
        let a = LANRecord(firstSeen: t0, lastSeen: t0, identifiers: [LANIdentifier(kind: .host, value: "x.local", network: net)])
        let b = LANRecord(firstSeen: t0, lastSeen: t0, identifiers: [LANIdentifier(kind: .host, value: "y.local", network: net)])
        try? inv.store.replace(with: [a, b])
        inv.scanDidFinish(input(obs("192.168.1.30", host: "x.local")))
        var both = obs("192.168.1.31", host: "x.local")
        both.hostNames = ["x.local", "y.local"]
        inv.scanDidFinish(input(both))
        #expect(inv.bindings[both.rowID] == .ambiguous)
        #expect(inv.editAvailability(forRow: both.rowID) != .available)
    }

    // MARK: own phone

    @Test func ownMACEnteredByUserIsLabelled() {
        let inv = inventory(dir())
        let o = obs("192.168.1.20", own: true)
        #expect(ok(inv.save(LANEdit(enteredMAC: "AA-BB-CC-DD-EE-02"), forRow: o.rowID, input: input(o))))
        #expect(inv.records.first?.enteredMAC == "aa:bb:cc:dd:ee:02")
        #expect(inv.records.first?.isEdited == true)
        guard case .saved(let saved) = inv.overlay(forRow: o.rowID) else { Issue.record("no overlay"); return }
        var phone = DiscoveredDevice(hostname: "iPhone", ipAddress: "192.168.1.20")
        #expect(phone.macDisplay(isOwnPhone: true) == "Not readable by iOS")
        phone.saved = saved
        #expect(phone.macDisplay(isOwnPhone: true) == "aa:bb:cc:dd:ee:02 (entered by you)")
        #expect(phone.macDisplay(isOwnPhone: false) == "Unknown")
        phone.macAddress = "11:22:33:44:55:66"
        #expect(phone.macDisplay(isOwnPhone: true) == "11:22:33:44:55:66")
    }

    @Test func invalidEnteredMACIsRejected() {
        let inv = inventory(dir())
        let o = obs("192.168.1.20", own: true)
        #expect(failure(inv.save(LANEdit(name: "Me", enteredMAC: "not a mac"), forRow: o.rowID, input: input(o))) == .invalidMAC)
        #expect(inv.records.isEmpty)
    }

    @Test func wellFormedAddressNoDeviceOwnsIsRejectedAsNotOwn() {
        let inv = inventory(dir())
        let o = obs("192.168.1.20", own: true)
        for mac in ["01:00:5e:00:00:01", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "00:00:5e:00:01:07"] {
            let result = inv.save(LANEdit(name: "Me", enteredMAC: mac), forRow: o.rowID, input: input(o))
            #expect(failure(result) == .notOwnMAC, "\(mac)")
            #expect(LANEditError.forMAC(mac) == .notOwnMAC, "\(mac)")
        }
        #expect(inv.records.isEmpty)
        #expect(LANEditError.forMAC("not a mac") == .invalidMAC)
        #expect(LANEditError.forMAC("aa:bb:cc:dd:ee") == .invalidMAC)
        // A fullwidth digit is a hex digit to Character but not to UInt8, so it is a format error, not "not own".
        #expect(LANEditError.forMAC("\u{FF41}a:bb:cc:dd:ee:ff") == .invalidMAC)
        #expect(LANMatcher.normalizeMAC("\u{FF41}a:bb:cc:dd:ee:ff") == nil)
        #expect(LANMatcher.macOctets("\u{FF41}a:bb:cc:dd:ee:ff") == nil)
        #expect(LANEditError.notOwnMAC.message != LANEditError.invalidMAC.message)
        #expect(LANMatcher.normalizeMAC("a:b:c:d:e:f") == "0a:0b:0c:0d:0e:0f")
    }

    @Test func clearingEnteredMACRemovesIt() {
        let inv = inventory(dir())
        let o = obs("192.168.1.20", own: true)
        inv.save(LANEdit(name: "Me", enteredMAC: "aa:bb:cc:dd:ee:02"), forRow: o.rowID, input: input(o))
        inv.save(LANEdit(name: "Me", enteredMAC: ""), forRow: o.rowID, input: input(o))
        #expect(inv.records.first?.enteredMAC == nil)
    }

    @Test func enteredMACRoundTripsThroughTheFile() {
        let d = dir()
        let o = obs("192.168.1.20", own: true)
        inventory(d).save(LANEdit(enteredMAC: "aa:bb:cc:dd:ee:02"), forRow: o.rowID, input: input(o))
        #expect(inventory(d).records.first?.enteredMAC == "aa:bb:cc:dd:ee:02")
    }
}
