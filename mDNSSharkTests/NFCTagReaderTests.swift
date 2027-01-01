import Testing
import Foundation
import DeviceFingerprint
@testable import mDNSShark

@MainActor @Suite("NFC tags") struct NFCTagReaderTests {
    private func tag(_ last: UInt8) -> NFCTagReading { NFCTagReading(type: "ISO 15693", id: Data([0xE0, 0x04, 1, 2, 3, 4, 5, last])) }

    @Test func aTagReadAgainMovesUp() {
        let reader = NFCTagReader()
        reader.add(tag(1)); reader.add(tag(2)); reader.add(tag(1))
        #expect(reader.tags.map(\.reading) == [tag(1), tag(2)])
        var changed = tag(1)
        changed.ndef = .writable(capacity: 48)
        reader.add(changed)
        #expect(reader.tags.count == 3)
    }

    @Test func aRowKeepsItsIdentity() {
        let reader = NFCTagReader()
        reader.add(tag(1))
        let first = reader.tags[0]
        reader.add(tag(1))
        #expect(reader.tags.map(\.id) == [first.id] && reader.tags[0] != first)
    }

    @Test func aFullReadReplacesAPartialOne() {
        let reader = NFCTagReader()
        var partial = tag(1)
        partial.more = [.init("NDEF error", "Tag connection lost")]
        reader.add(partial, isComplete: false)
        reader.add(tag(1))
        #expect(reader.tags.map(\.reading) == [tag(1)])
        reader.add(partial, isComplete: false)
        #expect(reader.tags.map(\.reading) == [tag(1)])
    }

    @Test func theRecordCountIsInTheTitle() {
        #expect([0, 1, 2].map(NFCTagView.storedTitle) == ["Stored on it", "Stored on it, 1 record", "Stored on it, 2 records"])
    }
}
