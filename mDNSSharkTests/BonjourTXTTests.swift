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

    @Test("the first of several equal keys wins, in any case of its letters")
    func duplicateKeys() {
        #expect(read(text("a=1"), text("a=2")) == ["a": "1"])
        #expect(read(text("Model=1"), text("model=2")) == ["Model": "1"])
        #expect(read(text("a"), text("a=2")) == ["a": ""])
        #expect(read(text("md=") + [0xFF], text("md=X")) == ["md (hex)": "ff"])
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

    @Test("a slice that does not start at zero is read the same")
    func slice() {
        #expect(NetworkScanner.txtRecords(from: Data([9, 9, 3] + text("a=1")).dropFirst(2)) == ["a": "1"])
    }
}
