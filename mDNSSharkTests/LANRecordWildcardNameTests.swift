import Testing
import Foundation
@testable import mDNSShark

@Suite("Saved wildcard names") struct LANRecordWildcardNameTests {
    @Test(arguments: [("*.lan", nil), ("printer.lan", "printer.lan")] as [(String, String?)])
    func aSavedWildcardNameIsDropped(saved: String, loaded: String?) throws {
        var record = LANRecord(userName: "*mine", firstSeen: .now, lastSeen: .now)
        record.lastObserved.name = saved
        let copy = try JSONDecoder().decode(LANRecord.self, from: JSONEncoder().encode(record))
        #expect(copy.lastObserved.name == loaded)
        #expect(copy.userName == "*mine")
    }
}
