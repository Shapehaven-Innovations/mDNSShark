// mDNSSharkTests/BonjourTXTTests.swift
import Testing
import Foundation
@testable import mDNSShark

@Suite("Bonjour TXT entries are read as a device sends them")
struct BonjourTXTTests {
    /// The record made of `entries`, each after its length byte.
    private func read(_ entries: [UInt8]..., then rest: [UInt8] = []) -> [String: String]? {
        NetworkScanner.txtRecords(from: Data(entries.flatMap { [UInt8($0.count)] + $0 } + rest))
    }
    private func text(_ text: String) -> [UInt8] { Array(text.utf8) }

    @Test("a key without a value is kept and does not crash")
    func keyWithoutValue() {
        #expect(read(text("flag"), text("md=X")) == ["flag": "", "md": "X"])
    }

    @Test("an empty value stays empty, and a value keeps its own equals signs")
    func plainValues() {
        #expect(read(text("a="), text("b=c=d"), text("fn=Büro")) == ["a": "", "b": "c=d", "fn": "Büro"])
        #expect(NetworkScanner.txtRecords(from: nil) == nil && read() == [:])
    }

    @Test("bytes that are not UTF-8 are shown as hex, under a key nothing reads a name or model from")
    func notText() {
        #expect(read(text("md=") + [0xFF, 0xFE], text("a=1")) == ["md (hex)": "ff fe", "a": "1"])
        #expect(read([0xFF] + text("=ab"), text("a=1")) == ["ff": "ab", "a": "1"])
    }

    @Test("the first of several equal keys wins, in any case of its letters, and the later ones stay beside it")
    func duplicateKeys() {
        #expect(read(text("a=1"), text("a=2")) == ["a": "1", "a (2)": "2"])
        #expect(read(text("Model=1"), text("model=2"), text("model=3")) == ["Model": "1", "model (2)": "2", "model (3)": "3"])
        #expect(read(text("a=1"), text("a (2)=x"), text("a=2")) == ["a": "1", "a (2)": "x", "a (3)": "2"])
        #expect(read(text("a"), text("a=2")) == ["a": "", "a (2)": "2"])
        #expect(read(text("md=") + [0xFF], text("md=X")) == ["md (hex)": "ff", "md (2)": "X"])
    }

    @Test("a malformed entry does not hide the others")
    func malformedEntries() {
        #expect(read([], text("md=X"), []) == ["md": "X"])
        #expect(read([]) == [:])
        #expect(read(text("=x"), text("md=X")) == ["": "x", "md": "X"])
        #expect(read(text("md=X"), then: [200] + text("a=1")) == ["md": "X", "a": "1"])
        #expect(read(text("md=X"), then: [9]) == ["md": "X"])
    }

    @Test("entries of full length are whole, also in a record over 255 bytes")
    func longRecord() {
        let long = String(repeating: "a", count: 253)
        #expect(read(text("k=" + long), text("l=" + long), text("md=X")) == ["k": long, "l": long, "md": "X"])
    }

    private func row() -> NetworkScanner.Device { NetworkScanner.Device(serviceName: "Den", serviceDomain: "local.", serviceType: "_hap._tcp") }

    @Test("the browse fills the record at once, the resolve wins per key, and a differing browse value stays beside it")
    func browseAndResolve() {
        let device = row()
        #expect(device.noteBrowse(txt: Data([4] + text("md=A") + [3] + text("b=1")), interfaces: ["en0"]))
        #expect(device.txtRecords == ["md": "A", "b": "1"] && device.interfaces == ["en0"])
        #expect(!device.noteBrowse(txt: Data([4] + text("md=A") + [3] + text("b=1")), interfaces: ["en0"]))
        device.resolvedTXT = ["md": "B", "c": "2"]
        #expect(device.txtRecords == ["md": "B", "b": "1", "c": "2"] && device.changedTXT == ["md": "A"])
        #expect(device.noteBrowse(txt: nil, interfaces: ["utun3"]) && device.interfaces == ["en0", "utun3"] && device.changedTXT == ["md": "A"])
        let service = BonjourService(serviceType: "_hap._tcp", serviceName: "Den", port: 1, txtRecords: device.txtRecords ?? [:], changedTXT: device.changedTXT,
                                     interfaces: device.interfaces, domain: "example.com.")
        #expect(service.txtLines == ["b: 1", "c: 2", "md: B", "md (browse): A"] && service.notes == ["Domain example.com.", "Interface en0, utun3"])
    }

    @Test("an empty friendly name falls back to the other key")
    func friendlyName() {
        let device = row()
        device.resolvedTXT = ["fn": "", "n": "Living Room"]
        #expect(device.friendlyName == "Living Room")
        device.resolvedTXT = ["fn": "Den", "n": "x"]
        #expect(device.friendlyName == "Den")
    }

    @Test("a service that goes away keeps its row and says since when, until it is back")
    func goneAndBack() {
        let scanner = NetworkScanner(), when = Date(timeIntervalSince1970: 1_000)
        scanner.isScanning = true
        let den = row()
        scanner.devices = [den]
        scanner.noteRemoved(name: "Den", type: "_hap._tcp", domain: "example.com.", token: scanner.scanToken, at: when)
        scanner.noteRemoved(name: "Den", type: "_hap._tcp", domain: "local.", token: scanner.scanToken + 1, at: when)
        #expect(den.removedAt == nil)
        scanner.noteRemoved(name: "Den", type: "_hap._tcp", domain: "local.", token: scanner.scanToken, at: when)
        #expect(scanner.devices.count == 1 && den.removedAt == when)
        func notes() -> [String] { BonjourService(serviceType: "_hap._tcp", serviceName: "Den", port: 1, removedAt: den.removedAt).notes }
        // True when the device withdrew it and when the phone lost the network.
        #expect(notes() == ["Not seen since \(when.formatted(date: .omitted, time: .shortened))"])
        scanner.appendBrowsedService(name: "Den", type: "_hap._tcp", domain: "local.", token: scanner.scanToken)
        #expect(scanner.devices.count == 1 && den.removedAt == nil && notes().isEmpty)
        // Ending a scan stops the browsers, which says nothing about the services.
        scanner.isScanning = false
        scanner.noteRemoved(name: "Den", type: "_hap._tcp", domain: "local.", token: scanner.scanToken, at: when)
        #expect(den.removedAt == nil)
    }

    @Test("browse changes add a service once, update it, and take it on a second interface as the same one")
    func browseChanges() {
        let scanner = NetworkScanner()
        scanner.isScanning = true
        func found(_ name: String, _ record: String, _ interfaces: [String]) {
            scanner.appendBrowsedService(name: name, type: "_hap._tcp", domain: "local.", token: scanner.scanToken, txt: Data([UInt8(record.utf8.count)] + text(record)), interfaces: interfaces)
        }
        found("Den", "v=1", ["en0"])
        found("Hall", "v=1", ["en0"])
        found("Den", "v=2", ["en0"])
        found("Den", "v=2", ["en0", "en2"])
        scanner.noteRemoved(name: "Hall", type: "_hap._tcp", domain: "local.", token: scanner.scanToken)
        #expect(scanner.devices.map(\.serviceName) == ["Den", "Hall"] && scanner.devices.map { $0.removedAt == nil } == [true, false])
        #expect(scanner.devices.first?.txtRecords == ["v": "2"] && scanner.devices.first?.interfaces == ["en0", "en2"])
        scanner.cancelScan()
    }

    @Test("a slice that does not start at zero is read the same")
    func slice() {
        #expect(NetworkScanner.txtRecords(from: Data([9, 9, 3] + text("a=1")).dropFirst(2)) == ["a": "1"])
    }
}
